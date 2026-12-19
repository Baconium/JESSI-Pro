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
    $webHost = eaglerHost($slot['label']);
    $db->commit();
    respond(200, ['eagler_host' => $webHost, 'host' => $ip ?: "relay.$domain",
                  'address' => $ip ?: $slot['label'].".$domain", 'base' => $base, 'ticket' => $ticket]);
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
