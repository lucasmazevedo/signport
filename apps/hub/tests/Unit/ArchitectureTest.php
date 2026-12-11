<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

arch('domain code does not depend on HTTP or the console')
    ->expect('App\Domain')
    ->not->toUse(['App\Http', 'App\Console', 'Illuminate\Http', 'Symfony\Component\HttpFoundation']);

arch('every application file declares strict types')->expect('App')->toUseStrictTypes();

arch('no debugging helpers reach the code')->expect(['dd', 'dump', 'var_dump', 'ray'])->not->toBeUsed();

arch('infrastructure does not depend on HTTP or the console')
    ->expect('App\Infrastructure')
    ->not->toUse(['App\Http', 'App\Console', 'Illuminate\Http', 'Symfony\Component\HttpFoundation']);

// D-A02: the library's parser keeps the last duplicate member, so only its signer may be reached.
arch('the JWT library token parser and validator are never used')
    ->expect(['Lcobucci\JWT\Token', 'Lcobucci\JWT\Encoding', 'Lcobucci\JWT\Validation', 'Lcobucci\JWT\Configuration', 'Lcobucci\JWT\JwtFacade'])
    ->not->toBeUsedIn('App');

// Lenient decoders would silently bypass the strict profile.
arch('cryptographic code uses only the strict decoders')
    ->expect(['json_decode', 'openssl_sign', 'openssl_verify'])
    ->not->toBeUsedIn(['App\Infrastructure', 'App\Domain']);

it('exposes only the public identity routes, and no authorization route yet', function (): void {
    $source = (string) file_get_contents(dirname(__DIR__, 2).'/routes/api.php');
    preg_match_all("/Route::(\w+)\('([^']+)'/", $source, $routes);
    expect($routes[1])->toBe(['get', 'get', 'options'])->and($routes[2])->toBe(['/.well-known/jwks.json', '/api/v1/instance', '/{path}']);
});

// Only the installation domain writes identity and key rows (plan §5.1), and keys are read through SigningKeyring.
arch('key administration stays out of the HTTP layer')
    ->expect(['App\Domain\Installation\Keys\KeyAdministration', 'App\Domain\Installation\InitializeInstallation', 'App\Infrastructure\Cryptography\Keyring\Keyring'])
    ->not->toBeUsedIn('App\Http');
