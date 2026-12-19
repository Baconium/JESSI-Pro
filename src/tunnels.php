<?php
declare(strict_types=1);

function eaglerHost(string $label): ?string {
    $domain = getenv('JESSI_EAGLER_DOMAIN');
    if (!$domain) return null;
    $host = $label . '.' . strtolower($domain);
    if (!str_contains($domain, '.') || !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
        throw new RuntimeException('Invalid Eaglercraft domain.');
    }
    return $host;
}

function deviceDigest(int $account): ?string {
    $key = $_SERVER['HTTP_X_JESSI_DEVICE'] ?? '';
    if (!is_string($key) || !preg_match('/^[a-f0-9]{64}$/D', $key)) return null;
    return hash('sha256', "device/$account/$key", true);
}

function accountInfo(PDO $db, array $account): array {
    $q = $db->prepare('SELECT name FROM tunnel_names WHERE account_id = ? AND device_hash = ?');
    $q->execute([$account['id'], deviceDigest((int)$account['id'])]);
    $domain = getenv('JESSI_TUNNEL_DOMAIN');
    return ['email' => $account['email'], 'device_limit' => (int)$account['device_limit'],
            'server_name' => $q->fetchColumn() ?: null,
            'game_domain' => $domain && !filter_var($domain, FILTER_VALIDATE_IP) ? $domain : null,
            'browser_domain' => getenv('JESSI_EAGLER_DOMAIN') ?: null];
}

function reserveName(PDO $db, array $account, string $digest): never {
    $raw = file_get_contents('php://input', false, null, 0, 1025);
    $input = is_string($raw) && strlen($raw) <= 1024 ? json_decode($raw, true, 4) : null;
    $name = is_string($input['name'] ?? null) ? strtolower(trim($input['name'])) : '';
    if (!preg_match('/^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/D', $name) ||
        preg_match('/^[a-f0-9]{16}$/D', $name) || str_starts_with($name, 'xn--') ||
        in_array($name, ['relay','www','api','admin','support','jessi','jessipro','eaglercraft'], true)) {
        $db->rollBack();
        fail(422, 'Name must be 3-32 characters, lowercase letters, digits, or hyphens, and cannot start or end with a hyphen. If your name meets this criteria, it may already be taken.');
    }
    $id = $account['id'];
    $device = deviceDigest((int)$id);
    if ($device === null) { $db->rollBack(); fail(400, 'Device key required.'); }
    $q = $db->prepare('SELECT name FROM tunnel_names WHERE account_id = ? AND device_hash = ?');
    $q->execute([$id, $device]);
    $current = $q->fetchColumn();
    $q = $db->prepare('SELECT 1 FROM tunnel_names WHERE token_hash = ? AND device_hash <> ?');
    $q->execute([$digest, $device]);
    if ($q->fetchColumn()) { $db->rollBack(); fail(409, 'This session has a different device key.'); }
    try {
        if ($current !== false) {
            $q = $db->prepare('UPDATE tunnel_names SET name = ?, token_hash = ? WHERE account_id = ? AND device_hash = ?');
        } else {
            $q = $db->prepare('INSERT INTO tunnel_names (name, token_hash, account_id, device_hash) VALUES (?, ?, ?, ?)');
        }
        $q->execute([$name, $digest, $id, $device]);
    } catch (PDOException $e) {
        $db->rollBack();
        if (($e->errorInfo[1] ?? 0) == 1062) fail(409, 'Name already taken.');
        throw $e;
    }
    $info = accountInfo($db, $account);
    $db->commit();
    respond(200, $info);
}

function resolveTunnel(PDO $db): never {
    $label = file_get_contents('php://input', false, null, 0, 33);
    if (!is_string($label) || !preg_match('/^[a-z0-9-]{3,32}$/D', $label)) fail(404, 'Offline');
    $sql = preg_match('/^[a-f0-9]{16}$/D', $label)
        ? 'SELECT t.id, t.label FROM tunnels t WHERE t.label = ?'
        : 'SELECT t.id, t.label FROM tunnel_names n JOIN tunnels t ON n.token_hash = t.token_hash AND t.account_id = n.account_id WHERE n.name = ?';
    $q = $db->prepare($sql . ' AND t.token_hash IS NOT NULL AND t.expires_at > UTC_TIMESTAMP(6)');
    $q->execute([$label]);
    $slot = $q->fetch(PDO::FETCH_ASSOC);
    if (!$slot) fail(404, 'Offline');
    respond(200, ['base' => 30000 + 6 * ((int)$slot['id'] - 1), 'label' => $slot['label']]);
}

function bindName(PDO $db, int $account, string $digest): ?string {
    $device = deviceDigest($account);
    if ($device === null) return null;
    $q = $db->prepare('SELECT name FROM tunnel_names WHERE account_id = ? AND device_hash = ?');
    $q->execute([$account, $device]);
    $name = $q->fetchColumn();
    if ($name === false) return null;
    $db->prepare('UPDATE tunnel_names SET token_hash = ? WHERE account_id = ? AND device_hash = ?')
       ->execute([$digest, $account, $device]);
    return $name;
}

function startTunnel(PDO $db, int $account, string $digest): never {
    $domain = getenv('JESSI_TUNNEL_DOMAIN');
    $ip = filter_var($domain, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4);
    $limit = filter_var(getenv('JESSI_TUNNEL_BLOCKS') === false ? '5000' : getenv('JESSI_TUNNEL_BLOCKS'), FILTER_VALIDATE_INT,
                       ['options' => ['min_range' => 1, 'max_range' => 5000]]);
    if (!$limit || !$domain || (!$ip && !filter_var("relay.$domain", FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME))) {
        $db->rollBack();
        fail(503, 'Tunnels are unavailable on this instance.');
    }
    $q = $db->prepare('SELECT id, label FROM tunnels WHERE account_id = ? AND (token_hash = ? OR token_hash IS NULL)
                       ORDER BY token_hash IS NULL, id LIMIT 1 FOR UPDATE');
    $q->execute([$account, $digest]);
    $slot = $q->fetch(PDO::FETCH_ASSOC);
    if (!$slot) {
        $label = bin2hex(random_bytes(8));
        $q = $db->prepare('INSERT INTO tunnels (account_id, label) VALUES (?, ?)');
        $q->execute([$account, $label]);
        $slot = ['id' => $db->lastInsertId(), 'label' => $label];
    }
    $base = 30000 + 6 * ((int)$slot['id'] - 1);
    if ((int)$slot['id'] > $limit) {
        $db->rollBack();
        fail(503, 'Relay port pool full');
    }
    $ticket = bin2hex(random_bytes(32));
    $q = $db->prepare('UPDATE tunnels SET token_hash = ?, ticket_hash = ?, expires_at = UTC_TIMESTAMP(6) + INTERVAL 2 MINUTE WHERE id = ?');
    $q->execute([$digest, hash('sha256', $ticket), $slot['id']]);
    $label = bindName($db, $account, $digest) ?? $slot['label'];
    // FRPS always registers the immutable origin. The public alias can
    // change independently, without dropping a live game connection.
    $webHost = eaglerHost($slot['label']);
    $db->commit();
    respond(200, ['browser_address' => eaglerHost($label), 'eagler_host' => $webHost,
                  'portless' => !$ip && getenv('JESSI_PORTLESS') === '1', 'host' => $ip ?: "relay.$domain",
                  'address' => $ip ?: $label.".$domain", 'base' => $base, 'ticket' => $ticket]);
}

function relayEvent(PDO $db): never {
    $deny = ['reject' => true, 'reject_reason' => 'Tunnel unavailable.'];
    $input = json_decode((string)file_get_contents('php://input', false, null, 0, 16385), true, 12);
    $op = $input['op'] ?? null;
    $event = $input['content'] ?? null;
    if (!is_array($event) || !in_array($op, ['Login','NewProxy','Ping','NewWorkConn'], true)) respond(200, $deny);
    $login = $op === 'Login' ? $event : ($event['user'] ?? null);
    $ticket = $login['metas']['ticket'] ?? null;
    if (!is_string($ticket) || !preg_match('/^[a-f0-9]{64}$/D', $ticket)) respond(200, $deny);
    $digest = hash('sha256', $ticket);
    $valid = 'ticket_hash = ? AND token_hash IS NOT NULL AND expires_at > UTC_TIMESTAMP(6)';
    if ($op === 'Ping') {
        $q = $db->prepare("UPDATE tunnels SET expires_at = UTC_TIMESTAMP(6) + INTERVAL 2 MINUTE WHERE $valid");
        $q->execute([$digest]);
        respond(200, $q->rowCount() === 1 ? ['reject' => false, 'unchange' => true] : $deny);
    }
    $q = $db->prepare("SELECT id, label FROM tunnels WHERE $valid");
    $q->execute([$digest]);
    $slot = $q->fetch(PDO::FETCH_ASSOC);
    if (!$slot) respond(200, $deny);
    if ($op === 'Login') {
        if (($event['user'] ?? '') !== '' || ($event['client_id'] ?? '') !== '') respond(200, $deny);
        unset($event['client_spec']);
        $event['run_id'] = bin2hex(random_bytes(16));
        respond(200, ['reject' => false, 'unchange' => false, 'content' => $event]);
    }
    if ($op === 'NewProxy') {
        $base = 30000 + 6 * ((int)$slot['id'] - 1);
        $port = $event['remote_port'] ?? null;
        $kind = $event['proxy_type'] ?? null;
        if ($kind === 'http') {
            $host = eaglerHost($slot['label']);
            if (!$host || ($event['proxy_name'] ?? '') !== "jessi-$base-eagler" ||
                ($event['custom_domains'] ?? []) !== [$host]) respond(200, $deny);
            foreach (['subdomain', 'group', 'group_key', 'host_header_rewrite', 'route_by_http_user',
                      'http_user', 'http_pwd', 'locations', 'headers', 'response_headers', 'remote_port'] as $field) {
                if (isset($event[$field])) respond(200, $deny);
            }
            respond(200, ['reject' => false, 'unchange' => true]);
        }
        if (!is_int($port) || $port < $base || $port > $base + 5 ||
            !in_array($kind, ['tcp','udp'], true) || ($port === $base && $kind !== 'tcp') ||
            ($event['proxy_name'] ?? '') !== "jessi-$port-$kind" || ($event['group'] ?? '') !== '') respond(200, $deny);
    }
    respond(200, ['reject' => false, 'unchange' => true]);
}
