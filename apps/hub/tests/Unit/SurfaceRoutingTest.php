<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

/**
 * Routes are keyed by domain at boot, so the profile cannot be changed inside a running test: each case boots the
 * application in its own process with its own origins and reads the route table. Both origins are always passed, so
 * a developer's .env cannot change the result (proc_open drops empty values, so "none" stands for no Console origin;
 * anything that is not an https origin is ignored).
 *
 * @return list<array{domain: string|null, uri: string, method: string}>
 */
function routesFor(array $origins): array
{
    $env = ['PATH' => (string) getenv('PATH'), 'HOME' => (string) getenv('HOME'), 'APP_KEY' => 'base64:'.base64_encode(str_repeat('k', 32))] + $origins;
    $process = proc_open(
        [PHP_BINARY, 'artisan', 'route:list', '--json'],
        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        dirname(__DIR__, 2),
        $env,
    );
    expect($process)->not->toBeFalse();
    $out = (string) stream_get_contents($pipes[1]);
    stream_get_contents($pipes[2]);
    proc_close($process);
    $routes = json_decode($out, true, 512, JSON_THROW_ON_ERROR);
    expect($routes)->toBeArray();

    return $routes;
}

it('keys the App and a separate Console to their own hosts, with the same paths on both', function (): void {
    $routes = routesFor(['SIGNPORT_ISSUER_ORIGIN' => 'https://app.signport.test', 'SIGNPORT_CONSOLE_ORIGIN' => 'https://console.signport.test']);
    $login = array_values(array_filter($routes, fn (array $r): bool => $r['uri'] === 'entrar' && str_contains($r['method'], 'GET')));
    $domains = array_map(fn (array $r): ?string => $r['domain'], $login);
    sort($domains);
    expect($domains)->toBe(['app.signport.test', 'console.signport.test']);
    foreach ($routes as $route) {
        if (str_starts_with((string) $route['uri'], 'api/')) {
            continue;
        }
        // No web route of either surface answers on any host.
        if (in_array($route['uri'], ['entrar', 'cadastro', 'configuracoes', 'sair', 'recuperar-senha'], true)) {
            expect($route['domain'])->toBeIn(['app.signport.test', 'console.signport.test']);
        }
    }
});

it('puts the Console under /console on the issuer host in the single-domain profile', function (): void {
    $routes = routesFor(['SIGNPORT_ISSUER_ORIGIN' => 'https://app.signport.test', 'SIGNPORT_CONSOLE_ORIGIN' => 'none']);
    $login = array_values(array_filter($routes, fn (array $r): bool => in_array($r['uri'], ['entrar', 'console/entrar'], true) && str_contains($r['method'], 'GET')));
    $uris = array_map(fn (array $r): string => $r['uri'], $login);
    sort($uris);
    expect($uris)->toBe(['console/entrar', 'entrar']);
    foreach ($login as $route) {
        expect($route['domain'])->toBe('app.signport.test');
    }
});
