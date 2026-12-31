<?php
declare(strict_types=1);

function analyticsDatabase(): PDO
{
    $config = require __DIR__ . '/config.local.php';
    $db = new PDO(
        'mysql:host=' . $config['host'] . ';dbname=' . $config['database'] . ';charset=utf8mb4',
        $config['user'],
        $config['password'],
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_TIMEOUT => 5,
            PDO::MYSQL_ATTR_SSL_CA => __DIR__ . '/ionos-puki-root.pem',
            PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
        ]
    );
    if (!$db->query("SHOW STATUS LIKE 'Ssl_cipher'")->fetchColumn(1)) {
        throw new RuntimeException('Database TLS required');
    }
    return $db;
}
