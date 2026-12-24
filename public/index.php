<?php
declare(strict_types=1);
require __DIR__ . '/../src/common.php';

function respond(int $status, array $body): never {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}
function fail(int $status, string $message): never { respond($status, ['error' => $message]); }
function authenticated(PDO $db): array {
    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (!preg_match('/^Bearer ([a-f0-9]{64})$/iD', $header, $m)) fail(401, 'Invalid authentication.');
    $digest = hash('sha256', $m[1]);
    $q = $db->prepare('SELECT a.id, a.email, a.device_limit FROM tokens t JOIN accounts a ON a.id = t.account_id WHERE t.token_hash = ?');
    $q->execute([$digest]);
    $account = $q->fetch(PDO::FETCH_ASSOC);
    if (!$account) fail(401, 'Invalid authentication');
    return [$account, $digest];
}

try {
    $method = $_SERVER['REQUEST_METHOD'] ?? '';
    $base = getenv('JESSI_BASE_PATH');
    if ($base === false || $base === '' || $base === '/') $base = '';
    elseif (!preg_match('#^/(?:[A-Za-z0-9._~-]+)(?:/[A-Za-z0-9._~-]+)*$#D', $base) || preg_match('#(?:^|/)\.{1,2}(?:/|$)#', $base)) throw new RuntimeException('Invalid base path');
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
    if (!is_string($path) || !str_starts_with($path, $base . '/')) fail(404, 'Not found');
    $path = substr($path, strlen($base));
    require __DIR__ . '/../src/tunnels.php';
    require __DIR__ . '/../src/backups.php';
    $routes = ['/api/name' => 'POST', '/api/route' => 'POST', '/api/tunnel' => 'POST', '/api/relay' => 'POST', '/api/login' => 'POST', '/api/logout-all-with-password' => 'POST', '/api/me' => 'GET', '/api/logout' => 'POST', '/api/logout-all' => 'POST',
        '/api/backup-list' => 'GET', '/api/backup-upload' => 'PUT', '/api/backup-download' => 'GET'];
    if (!isset($routes[$path])) fail(404, 'Not found');
    if ($method !== $routes[$path]) fail(405, 'Method not allowed');
    if ($path === '/api/route' && (!getenv('JESSI_ROUTER_IP') || ($_SERVER['REMOTE_ADDR'] ?? '') !== getenv('JESSI_ROUTER_IP'))) {
        fail(403, 'Forbidden');
    }
    $db = database();
    if ($path === '/api/route') resolveTunnel($db);
    if ($path === '/api/relay') relayEvent($db);
    if ($path === '/api/login' || $path === '/api/logout-all-with-password') {
        if (!admitLogin($db)) { header('Retry-After: 60'); fail(429, 'Too many requests.'); }
        if (!preg_match('~^application/json(?:\s*;|\s*$)~i', $_SERVER['CONTENT_TYPE'] ?? '')) fail(400, 'Expected JSON.');
        $raw = file_get_contents('php://input', false, null, 0, 8193);
        if ($raw === false || strlen($raw) > 8192) fail(400, 'Invalid request');
        try { $body = json_decode($raw, true, 8, JSON_THROW_ON_ERROR); } catch (JsonException $e) { fail(400, 'Invalid request.'); }
        if (!is_array($body) || !isset($body['email'], $body['password']) || !is_string($body['email']) || !is_string($body['password'])) fail(400, 'Invalid request.');
        $email = normalizeEmail($body['email']);
        $password = $body['password'];
        if ($email === null || !validPassword($password)) fail(401, 'Invalid credentials');
        $q = $db->prepare('SELECT id, password_hash FROM accounts WHERE email = ?');
        $q->execute([$email]);
        $account = $q->fetch(PDO::FETCH_ASSOC);
        $q->closeCursor();
        $dummy = '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2uheWG/igi.';
        $verified = password_verify($password, $account['password_hash'] ?? $dummy);
        if (!$account) fail(401, 'Invalid credentials');
        $db->beginTransaction();
        try {
            $q = $db->prepare('SELECT email, device_limit, password_hash, login_failures, login_locked_until FROM accounts WHERE id = ? FOR UPDATE');
            $q->execute([$account['id']]);
            $current = $q->fetch(PDO::FETCH_ASSOC);
            if (!$current || !hash_equals($account['password_hash'], $current['password_hash'])) { $db->rollBack(); fail(401, 'Invalid credentials.'); }
            $now = $db->query('SELECT UTC_TIMESTAMP(6)')->fetchColumn();
            if ($current['login_locked_until'] !== null && $current['login_locked_until'] > $now) { $db->commit(); fail(401, 'Invalid credentials.'); }
            $failures = $current['login_locked_until'] !== null ? 0 : (int)$current['login_failures'];
            if (!$verified) {
                ++$failures;
                $q = $db->prepare('UPDATE accounts SET login_failures = ?, login_locked_until = CASE WHEN ? >= 5 THEN UTC_TIMESTAMP(6) + INTERVAL 15 MINUTE ELSE NULL END WHERE id = ?');
                $q->execute([$failures, $failures, $account['id']]);
                $db->commit();
                fail(401, 'Invalid credentials.');
            }
            $q = $db->prepare('UPDATE accounts SET login_failures = 0, login_locked_until = NULL WHERE id = ?');
            $q->execute([$account['id']]);
            if ($path === '/api/logout-all-with-password') {
                $q = $db->prepare('DELETE FROM tokens WHERE account_id = ?');
                $q->execute([$account['id']]);
                $db->commit();
                respond(200, ['ok' => true]);
            }
            $q = $db->prepare('SELECT COUNT(*) FROM tokens WHERE account_id = ?');
            $q->execute([$account['id']]);
            if ((int)$q->fetchColumn() >= (int)$current['device_limit']) { $db->commit(); fail(409, 'Device limit reached.'); }
            $token = bin2hex(random_bytes(32));
            $q = $db->prepare('INSERT INTO tokens (token_hash, account_id) VALUES (?, ?)');
            $q->execute([hash('sha256', $token), $account['id']]);
            $db->commit();
        } catch (Throwable $e) { if ($db->inTransaction()) $db->rollBack(); throw $e; }
        respond(200, ['token' => $token, 'email' => $current['email'], 'device_limit' => (int)$current['device_limit']]);
    }
    if ($path === '/api/me') {
        [$account] = authenticated($db);
        respond(200, accountInfo($db, $account));
    }
    [$account, $digest] = authenticated($db);
    if (str_starts_with($path, '/api/backup-')) {
        $backupDirectory = getenv('JESSI_BACKUP_DIRECTORY') ?: __DIR__ . '/backups';
        if ($backupDirectory[0] !== '/') throw new RuntimeException('Backup directory must be an absolute path.');
        handleBackup($path, (int)$account['id'], $backupDirectory);
    }
    $db->beginTransaction();
    $q = $db->prepare('SELECT id FROM accounts WHERE id = ? FOR UPDATE');
    $q->execute([$account['id']]);
    if (!$q->fetchColumn()) { $db->rollBack(); fail(401, 'Invalid authentication.'); }
    $q = $db->prepare('SELECT account_id FROM tokens WHERE token_hash = ? AND account_id = ? FOR UPDATE');
    $q->execute([$digest, $account['id']]);
    if (!$q->fetchColumn()) { $db->rollBack(); fail(401, 'Invalid authentication.'); }
    if ($path === '/api/name') reserveName($db, $account, $digest);
    if ($path === '/api/tunnel') startTunnel($db, (int)$account['id'], $digest);
    if ($path === '/api/logout') {
        $q = $db->prepare('DELETE FROM tokens WHERE token_hash = ?');
        $q->execute([$digest]);
    } else {
        $q = $db->prepare('DELETE FROM tokens WHERE account_id = ?');
        $q->execute([$account['id']]);
    }
    $db->commit();
    respond(200, ['ok' => true]);
} catch (Throwable $e) {
    fail(500, 'Internal server error');
}
