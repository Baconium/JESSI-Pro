<?php
declare(strict_types=1);
require __DIR__ . '/../src/common.php';
umask(0077);
function usage(): never {
    fwrite(STDERR, "Usage: php bin/admin.php init | create EMAIL [LIMIT] | limit EMAIL LIMIT | unlock EMAIL | delete EMAIL\nFor create, supply a password (12-72 bytes)\n"); exit(2);
}
function limitValue(string $s): int {
    if (!preg_match('/^[1-9][0-9]{0,5}$/D', $s)) throw new InvalidArgumentException('Limit must be an integer from 1 to 999999');
    return (int)$s;
}
try {
    $cmd = $argv[1] ?? '';
    if (!in_array($cmd, ['init', 'create', 'limit', 'unlock', 'delete'], true)) usage();
    if (($cmd === 'init' && $argc !== 2) || ($cmd === 'create' && ($argc < 3 || $argc > 4)) || ($cmd === 'limit' && $argc !== 4) || (in_array($cmd, ['unlock', 'delete'], true) && $argc !== 3)) usage();
    $email = $cmd === 'init' ? null : normalizeEmail($argv[2]);
    if ($cmd !== 'init' && $email === null) throw new InvalidArgumentException('Invalid email.');
    $db = database();
    if ($cmd === 'init') {
        $db->exec('CREATE TABLE IF NOT EXISTS accounts (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, email VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE, password_hash VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL, device_limit INT UNSIGNED NOT NULL DEFAULT 5 CHECK(device_limit BETWEEN 1 AND 999999), login_failures INT UNSIGNED NOT NULL DEFAULT 0, login_locked_until DATETIME(6) NULL) ENGINE=InnoDB');
        $db->exec('CREATE TABLE IF NOT EXISTS tokens (token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY, account_id BIGINT UNSIGNED NOT NULL, INDEX tokens_account (account_id), CONSTRAINT tokens_account_fk FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE) ENGINE=InnoDB');
        $db->exec('CREATE TABLE IF NOT EXISTS tunnels (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            account_id BIGINT UNSIGNED NOT NULL,
            label CHAR(16) CHARACTER SET ascii NOT NULL UNIQUE,
            token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin UNIQUE,
            expires_at DATETIME(6) NULL,
            ticket_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin UNIQUE,
            FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
            FOREIGN KEY (token_hash) REFERENCES tokens(token_hash) ON DELETE SET NULL
        ) ENGINE=InnoDB');
        $db->exec('CREATE TABLE IF NOT EXISTS tunnel_names (
            account_id BIGINT UNSIGNED NOT NULL,
            device_hash BINARY(32) NOT NULL,
            PRIMARY KEY (account_id, device_hash),
            name VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
            token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL UNIQUE,
            FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
            FOREIGN KEY (token_hash) REFERENCES tokens(token_hash) ON DELETE SET NULL
        ) ENGINE=InnoDB');
        $db->exec('CREATE TABLE IF NOT EXISTS login_throttle (id TINYINT UNSIGNED NOT NULL PRIMARY KEY, window_start DATETIME(6) NOT NULL, attempts INT UNSIGNED NOT NULL, CHECK (id = 1)) ENGINE=InnoDB');
        $db->exec('INSERT IGNORE INTO login_throttle (id, window_start, attempts) VALUES (1, UTC_TIMESTAMP(6), 0)');
    } elseif ($cmd === 'create') {
        $limit = isset($argv[3]) ? limitValue($argv[3]) : 5;
        if (function_exists('posix_isatty') && posix_isatty(STDIN)) fwrite(STDERR, "Warning: terminal input may be logged in plaintext.\n");
        $line = fgets(STDIN, 75);
        if ($line === false) throw new InvalidArgumentException('Password required on stdin');
        $password = rtrim($line, "\r\n");
        if (!validPassword($password) || (!str_ends_with($line, "\n") && !feof(STDIN))) throw new InvalidArgumentException('Password must be 12–72 bytes');
        $hash = password_hash($password, PASSWORD_BCRYPT);
        $q = $db->prepare('INSERT INTO accounts (email, password_hash, device_limit) VALUES (?, ?, ?)');
        $q->execute([$email, $hash, $limit]);
    } elseif ($cmd === 'limit') {
        $limit = limitValue($argv[3]);
        $db->beginTransaction();
        try {
            $q = $db->prepare('SELECT id FROM accounts WHERE email = ? FOR UPDATE');
            $q->execute([$email]);
            $id = $q->fetchColumn();
            $q->closeCursor();
            if ($id === false) throw new RuntimeException('Account not found.');
            $q = $db->prepare('SELECT COUNT(*) FROM tokens WHERE account_id = ?');
            $q->execute([$id]);
            if ((int)$q->fetchColumn() > $limit) throw new RuntimeException('Revoke sessions before lowering the limit.');
            $q = $db->prepare('UPDATE accounts SET device_limit = ? WHERE id = ?');
            $q->execute([$limit, $id]);
            $db->commit();
        } catch (Throwable $e) {
            if ($db->inTransaction()) $db->rollBack();
            throw $e;
        }
    } elseif ($cmd === 'unlock') {
        $q = $db->prepare('UPDATE accounts SET login_failures = 0, login_locked_until = NULL WHERE email = ?');
        $q->execute([$email]);
    } else {
        $q = $db->prepare('DELETE FROM accounts WHERE email = ?');
        $q->execute([$email]);
        if (!$q->rowCount()) throw new RuntimeException('Account not found.');
    }
    fwrite(STDOUT, "OK\n");
} catch (InvalidArgumentException $e) {
    fwrite(STDERR, $e->getMessage() . "\n"); exit(1);
} catch (Throwable $e) {
    fwrite(STDERR, "Operation failed.\n"); exit(1);
}
