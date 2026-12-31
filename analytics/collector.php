<?php
declare(strict_types=1);

function validReport(mixed $report): bool
{
    $fields = ['installation', 'osVersion', 'jessiVersion', 'device', 'tunnel', 'keepalive'];
    if (!is_array($report) || count($report) !== count($fields)) return false;
    foreach ($fields as $key) {
        if (!is_string($report[$key] ?? null)) return false;
    }
    return preg_match('/^[0-9a-f]{64}$/D', $report['installation'])
        && preg_match('/^(?:macOS )?[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}$/D', $report['osVersion'])
        && preg_match('/^(?:[0-9][0-9A-Za-z.+_-]{0,31}|unknown)$/D', $report['jessiVersion'])
        && preg_match('/^[A-Za-z0-9][a-zA-Z0-9 (),._-]{0,95}$/D', $report['device'])
        && in_array($report['tunnel'], ['playit', 'upnp', 'pro', 'cloudflare', 'none'], true)
        && in_array($report['keepalive'], ['location', 'audio', 'trollstore', 'none'], true);
}

function recordHeartbeat(PDO $db, array $report): void
{
    $latest = $db->prepare(<<<'SQL'
        INSERT INTO jessi_installations
            (installation, os_version, jessi_version, device, tunnel, keepalive, last_seen)
        VALUES (UNHEX(:installation), :osVersion, :jessiVersion, :device, :tunnel, :keepalive, UTC_TIMESTAMP(6))
        ON DUPLICATE KEY UPDATE
            os_version = VALUES(os_version), jessi_version = VALUES(jessi_version),
            device = VALUES(device), tunnel = VALUES(tunnel), keepalive = VALUES(keepalive),
            last_seen = GREATEST(last_seen, VALUES(last_seen))
        SQL);
    $profile = $db->prepare(<<<'SQL'
        INSERT INTO jessi_report_profiles
            (installation, os_version, jessi_version, device, tunnel, keepalive)
        VALUES (UNHEX(:installation), :osVersion, :jessiVersion, :device, :tunnel, :keepalive)
        ON DUPLICATE KEY UPDATE profile_id = LAST_INSERT_ID(profile_id)
        SQL);
    $heartbeat = $db->prepare(<<<'SQL'
        INSERT INTO jessi_heartbeats (received_at, profile_id)
        SELECT last_seen, :profile FROM jessi_installations WHERE installation = UNHEX(:installation)
        SQL);

    $db->beginTransaction();
    try {
        $latest->execute($report);
        $profile->execute($report);
        $heartbeat->execute(['profile' => $db->lastInsertId(), 'installation' => $report['installation']]);
        $db->commit();
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
}
