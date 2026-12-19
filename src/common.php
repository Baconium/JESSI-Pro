<?php
declare(strict_types=1);

function database(): PDO {
    $path = getenv('JESSI_CONFIG');
    if (!$path || $path[0] !== '/' || !is_file($path)) throw new RuntimeException('Private configuration required.');
    $configPath = realpath($path);
    $public = realpath(__DIR__ . '/../public');
    if ($configPath === false || $public === false || $configPath === $public || str_starts_with($configPath, $public . '/')) throw new RuntimeException('Configuration must be private.');
    $c = require $configPath;
    if (!is_array($c)) throw new RuntimeException('Invalid configuration');
    foreach (['host', 'database', 'user', 'password'] as $key) if (!isset($c[$key]) || !is_string($c[$key])) throw new RuntimeException('Invalid configuration.');
    foreach (['host', 'database'] as $key) if (!preg_match('/^[A-Za-z0-9_.:-]+$/D', $c[$key])) throw new RuntimeException('Invalid database endpoint.');
    $port = $c['port'] ?? 3306;
    if (!is_int($port) || $port < 1 || $port > 65535) throw new RuntimeException('Invalid database port.');
    $tlsCa = getenv('JESSI_DB_TLS_CA');
    $tlsHost = getenv('JESSI_DB_TLS_HOST');
    if ($tlsHost !== false && ($tlsCa === false || $tlsCa === '' || !preg_match('/^[A-Za-z0-9.-]+$/D', $tlsHost))) throw new RuntimeException('Invalid TLS hostname.');
    $options = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false];
    if ($tlsCa !== false) {
        if ($tlsCa === '' || $tlsCa[0] !== '/' || !is_file($tlsCa) || isset($c['socket'])) throw new RuntimeException('Invalid TLS Certificate Authority.');
        $options[PDO::MYSQL_ATTR_SSL_CA] = $tlsCa;
        $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = true;
    }
    if (isset($c['socket'])) {
        if (!is_string($c['socket']) || $c['socket'] === '' || str_contains($c['socket'], ';')) throw new RuntimeException('Invalid socket.');
        $endpoint = 'unix_socket=' . $c['socket'];
    } else $endpoint = 'host=' . ($tlsHost !== false ? $tlsHost : $c['host']) . ';port=' . $port;
    $db = new PDO('mysql:' . $endpoint . ';dbname=' . $c['database'] . ';charset=utf8mb4', $c['user'], $c['password'], $options);
    if ($tlsCa !== false) {
        $cipher = $db->query("SHOW STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_NUM);
        if (empty($cipher[1])) throw new RuntimeException('Database TLS could not be negotiated.');
    }
    $db->exec('SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED');
    return $db;
}

function normalizeEmail(string $email): ?string {
    if (strlen($email) > 254 || $email !== trim($email) || !preg_match('/^[\x21-\x7e]+$/D', $email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) return null;
    return strtolower($email);
}

function validPassword(string $password): bool {
    return strlen($password) >= 12 && strlen($password) <= 72 && !str_contains($password, "\0");
}

function admitLogin(PDO $db): bool {
    $db->beginTransaction();
    try {
        $row = $db->query('SELECT id FROM login_throttle WHERE id = 1 FOR UPDATE')->fetchColumn();
        if ($row === false) throw new RuntimeException('Throttle not initialized');
        $expired = (int)$db->query('SELECT UTC_TIMESTAMP(6) >= window_start + INTERVAL 60 SECOND FROM login_throttle WHERE id = 1')->fetchColumn();
        if ($expired) $db->exec('UPDATE login_throttle SET window_start = UTC_TIMESTAMP(6), attempts = 0 WHERE id = 1');
        $count = (int)$db->query('SELECT attempts FROM login_throttle WHERE id = 1')->fetchColumn();
        if ($count >= 120) { $db->commit(); return false; }
        $db->exec('UPDATE login_throttle SET attempts = attempts + 1 WHERE id = 1');
        $db->commit();
        return true;
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
}
