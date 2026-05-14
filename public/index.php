<?php

declare(strict_types=1);

use Tasmi\Auth\Env;
use Tasmi\Auth\TokenProxy;

require __DIR__ . '/../src/Env.php';
require __DIR__ . '/../src/TokenProxy.php';

ini_set('display_errors', '0');
ini_set('log_errors', '1');

$env    = Env::load(__DIR__ . '/../.env');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path   = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '/';

if ($path !== '/auth/exchange' && $path !== '/auth/refresh') {
    http_response_code(404);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'not_found']);
    return;
}

if ($method !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    header('Content-Type: application/json');
    echo json_encode(['error' => 'method_not_allowed']);
    return;
}

$raw  = file_get_contents('php://input');
$body = $raw === '' || $raw === false ? null : json_decode($raw, true);

if (!is_array($body)) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid_request', 'error_description' => 'request body must be a JSON object']);
    return;
}

try {
    $proxy = new TokenProxy(
        $env->require('QURAN_CLIENT_ID'),
        $env->require('QURAN_CLIENT_SECRET'),
        $env->require('QURAN_TOKEN_URL'),
    );
} catch (\RuntimeException $e) {
    error_log('[tasmi-auth] config error: ' . $e->getMessage());
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'server_misconfigured']);
    return;
}

if ($path === '/auth/exchange') {
    $proxy->exchange($body);
    return;
}

$proxy->refresh($body);
