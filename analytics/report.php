<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') exit;
require __DIR__ . '/database.php';

$db = analyticsDatabase();
echo "JESSI opt-in usage   ", gmdate('Y-m-d H:i:s'), " UTC\n\n";
foreach (explode(';', file_get_contents(__DIR__ . '/report.sql')) as $sql) {
    if (trim($sql) === '') continue;
    $rows = $db->query($sql)->fetchAll(PDO::FETCH_ASSOC);
    if (!$rows) continue;
    $widths = array_map('strlen', array_keys($rows[0]));
    foreach ($rows as $row) {
        foreach (array_values($row) as $i => $cell) $widths[$i] = max($widths[$i], strlen((string)$cell));
    }
    array_unshift($rows, array_keys($rows[0]));
    foreach ($rows as $row) {
        foreach (array_values($row) as $i => $cell) echo str_pad((string)$cell, $widths[$i] + 2);
        echo "\n";
    }
    echo "\n";
}
