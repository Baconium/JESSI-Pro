<?php
declare(strict_types=1);

const BACKUP_FILENAME = '[0-9]{2}-[0-9]{2}-[0-9]{4} - \\[[0-9]{1,12}\\]\\.xz';
const BACKUP_DEVICE = '[a-f0-9]{64}';
const BACKUP_SERVER = '[A-Za-z0-9_-]{2,340}';
const BACKUP_ID = '[a-f0-9]{32}';

function backupParameter(string $name, string $pattern): string {
    $value = $_GET[$name] ?? null;
    if (!is_string($value) || !preg_match('~^' . $pattern . '$~D', $value)) {
        fail(400, 'Invalid backup request.');
    }
    return $value;
}

function backupEntry(string $path): ?array {
    $pattern = '~^(' . BACKUP_DEVICE . ')/(' . BACKUP_SERVER . ')/(' . BACKUP_ID
        . ')--(' . BACKUP_FILENAME . ')\\.enc$~D';
    if (!preg_match($pattern, $path, $matches)) return null;
    preg_match('/\\[([0-9]+)\\]\\.xz$/D', $matches[4], $date);
    return ['device' => $matches[1], 'server' => $matches[2], 'id' => $matches[3],
            'name' => $matches[4], 'timestamp' => (int)$date[1]];
}

function openBackupArchive(string $path, bool $write): ZipArchive {
    $zip = new ZipArchive();
    $flags = $write ? ZipArchive::CREATE : ZipArchive::RDONLY;
    if ($zip->open($path, $flags) !== true) throw new RuntimeException('Failed to open backup archive.');
    return $zip;
}

function createBackupEntry(string $archive, string $entry, string $prefix, int $retention, $upload, int $length): never {
    $shard = hexdec(substr(hash('sha256', $archive), 0, 2)) % 32;
    $lock = fopen(dirname($archive) . '/.lock-' . $shard, 'c');
    if ($lock === false || !flock($lock, LOCK_EX)) throw new RuntimeException('Failed to lock backup archive.');
    try {
        $zip = openBackupArchive($archive, true);
        $existing = $zip->statName($entry);
        if ($existing !== false && $existing['size'] !== $length) {
            fail(409, 'This backup already exists with a different size.');
        }
        if ($existing === false) {
            $uploadPath = stream_get_meta_data($upload)['uri'];
            if (!$zip->addFile($uploadPath, $entry) || !$zip->setCompressionName($entry, ZipArchive::CM_STORE)) {
                throw new RuntimeException('Failed to add encrypted backup.');
            }
        }

        $entries = [$entry => backupEntry($entry)['timestamp']];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $name = $zip->getNameIndex($i);
            if (is_string($name) && str_starts_with($name, $prefix) && ($metadata = backupEntry($name)) !== null) {
                $entries[$name] = $metadata['timestamp'];
            }
        }
        uksort($entries, static fn($a, $b) => ($entries[$b] <=> $entries[$a]) ?: strcmp($b, $a));
        $overflow = array_slice(array_keys($entries), $retention);
        foreach ($overflow as $name) {
            if (!$zip->deleteName($name)) throw new RuntimeException('Failed to apply backup retention.');
        }
        if (!$zip->close()) throw new RuntimeException('Failed to save backup archive.');
    } finally {
        fclose($upload);
        flock($lock, LOCK_UN);
        fclose($lock);
    }
    respond(200, ['ok' => true, 'retained' => !in_array($entry, $overflow, true)]);
}

function handleBackup(string $route, int $account, string $directory): never {
    if (!is_file($directory . '/.htaccess') || !class_exists(ZipArchive::class)) {
        fail(503, 'Cloud backup storage is unavailable.');
    }
    $archive = $directory . '/' . $account . '.zip';

    if ($route === '/api/backup-list') {
        $backups = [];
        if (is_file($archive)) {
            $zip = openBackupArchive($archive, false);
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = $zip->getNameIndex($i);
                if (is_string($name) && ($entry = backupEntry($name)) !== null) $backups[] = $entry;
            }
            $zip->close();
        }
        respond(200, ['backups' => $backups]);
    }

    $device = backupParameter('device', BACKUP_DEVICE);
    $server = backupParameter('server', BACKUP_SERVER);
    $id = backupParameter('id', BACKUP_ID);
    $name = backupParameter('name', BACKUP_FILENAME);
    $prefix = $device . '/' . $server . '/';
    $entry = $prefix . $id . '--' . $name . '.enc';

    if ($route === '/api/backup-upload') {
        umask(0077);
        $retention = (int)backupParameter('keep', '[1-9][0-9]{0,3}');
        $length = filter_var($_SERVER['CONTENT_LENGTH'] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 72]]);
        if ($length === false || ($_SERVER['CONTENT_TYPE'] ?? '') !== 'application/octet-stream') {
            fail(400, 'Expected an encrypted backup with a content length.');
        }

        $upload = tmpfile();
        $input = fopen('php://input', 'rb');
        if ($upload === false || $input === false) throw new RuntimeException('Failed to stage backup upload.');
        $copied = stream_copy_to_stream($input, $upload, $length);
        fclose($input);
        rewind($upload);
        if ($copied !== $length || fread($upload, 4) !== 'JBK1') {
            fclose($upload);
            fail(400, 'The encrypted backup is incomplete or invalid.');
        }
        createBackupEntry($archive, $entry, $prefix, $retention, $upload, $length);
    }

    if (!is_file($archive)) fail(404, 'Backup not found.');
    $zip = openBackupArchive($archive, false);
    $metadata = $zip->statName($entry);
    if ($metadata === false || ($stream = $zip->getStream($entry)) === false) {
        $zip->close();
        fail(404, 'Backup not found.');
    }
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . $metadata['size']);
    header('Cache-Control: no-store, no-transform');
    header('X-Content-Type-Options: nosniff');
    fpassthru($stream);
    fclose($stream);
    $zip->close();
    exit;
}
