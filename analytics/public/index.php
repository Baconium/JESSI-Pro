<?php
declare(strict_types=1);

ini_set('display_errors', '0');
header('Cache-Control: no-store');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    http_response_code(405);
    exit;
}
if (strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0])) !== 'application/json') {
    http_response_code(415);
    exit;
}

try {
    $body = file_get_contents('php://input', false, null, 0, 1025);
    if ($body === false || strlen($body) > 1024) {
        http_response_code(413);
        exit;
    }
    $private = dirname(__DIR__, 2) . '/.jessi-analytics-private';
    require $private . '/collector.php';
    $report = json_decode($body, true, 3);
    if (!validReport($report)) {
        http_response_code(400);
        exit;
    }
    require $private . '/database.php';
    recordHeartbeat(analyticsDatabase(), $report);
    http_response_code(204);
} catch (Throwable $e) {
    http_response_code(503);
}
