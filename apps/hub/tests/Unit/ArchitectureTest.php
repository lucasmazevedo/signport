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

it('exposes no API route yet', function (): void {
    $source = (string) file_get_contents(dirname(__DIR__, 2).'/routes/api.php');
    expect(preg_match('/Route::|->(get|post|put|patch|delete)\(/', $source))->toBe(0);
});
