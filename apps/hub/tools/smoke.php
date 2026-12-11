<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Boots the application behind PHP's development server and checks the canonical error contract over real
// HTTP, with APP_ENV unset (that is, the closed "production" default) and a hostile debug flag.

$root = dirname(__DIR__);
$server = proc_open(
    [PHP_BINARY, '-S', '127.0.0.1:8089', '-t', "$root/public", "$root/public/index.php"],
    [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
    $pipes,
    $root,
    ['APP_DEBUG' => 'true', 'PATH' => (string) getenv('PATH')],
);
if ($server === false) {
    exit(1);
}
/** @return array{string, string}|null headers and body */
function httpExchange(string $method, string $content, string $path = '/nope'): ?array
{
    $context = stream_context_create(['http' => [
        'method' => $method, 'header' => "Content-Type: application/json\r\n", 'content' => $content, 'ignore_errors' => true, 'timeout' => 5,
    ]]);
    $body = @file_get_contents('http://127.0.0.1:8089'.$path, false, $context);
    $headers = array_filter(http_get_last_response_headers() ?? [], 'is_string');

    return $body === false ? null : [implode("\n", $headers), $body];
}

/** @param array{string, string} $response */
function isCanonicalError(array $response, string $statusCode, string $code): bool
{
    [$headers, $body] = $response;
    $json = json_decode($body, true);

    return str_contains($headers, $statusCode) && str_contains($headers, 'application/json') && is_array($json)
        && ($json['code'] ?? null) === $code && stripos($headers, 'X-Correlation-Id:') !== false;
}

for ($i = 0; $i < 100 && httpExchange('GET', '') === null; $i++) {
    usleep(100_000);
}
$cases = [
    'unknown route' => ['GET', '', '404', 'NOT_FOUND'],
    'body above the application limit' => ['POST', str_repeat('a', 70_000), '413', 'PAYLOAD_TOO_LARGE'],
    'key set of a closed installation' => ['GET', '', '503', 'SERVICE_UNAVAILABLE', '/.well-known/jwks.json'],
    'identity of a closed installation' => ['GET', '', '503', 'SERVICE_UNAVAILABLE', '/api/v1/instance'],
    // Above PHP's post_max_size: PHP's startup warning must not reach the response.
    'body above post_max_size' => ['POST', str_repeat('a', 200_000), '413', 'PAYLOAD_TOO_LARGE'],
];
$status = 0;
foreach ($cases as $name => $case) {
    [$method, $content, $statusCode, $code] = $case;
    $response = httpExchange($method, $content, $case[4] ?? '/nope');
    if ($response === null || ! isCanonicalError($response, $statusCode, $code)) {
        echo "smoke FAILED: $name\n".implode("\n", $response === null ? [] : $response)."\n";
        $status = 1;
    }
}
echo $status === 0 ? "smoke passed\n" : '';
proc_terminate($server);
exit($status);
