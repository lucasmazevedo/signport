<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\IdentityConfiguration;
use App\Domain\Installation\IdentityUnavailable;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\StageGate;
use App\Infrastructure\Database\DatabaseTransport;
use Tests\Support\Schemas;

function identityWith(string $mode, mixed $origin, mixed $name = 'Hub', mixed $source = 'https://code.example.test/hub'): IdentityConfiguration
{
    $environment = $mode === 'testing' ? 'testing' : 'local';
    $operating = new OperatingMode($mode, $environment, $environment, false, StageGate::ofThisBuild(), fn () => throw new LogicException('identity must not need an installation'));

    return IdentityConfiguration::validated($origin, $name, $source, $operating, Schemas::validator());
}

it('normalizes the issuer origin', function (string $origin, string $normalized): void {
    expect(identityWith('development', $origin)->issuerOrigin)->toBe($normalized);
})->with([
    ['https://hub.example.test', 'https://hub.example.test'],
    ['https://HUB.Example.test:8443', 'https://hub.example.test:8443'],
    ['https://assinatura-clínica.example.test', 'https://xn--assinatura-clnica-pvb.example.test'],
    ['https://faß.example.test', 'https://xn--fa-hia.example.test'],
    ['https://localhost:8000', 'https://localhost:8000'],
    ['https://127.0.0.1:8000', 'https://127.0.0.1:8000'],
]);

it('refuses anything that is not a canonical https origin', function (mixed $origin): void {
    expect(fn () => identityWith('development', $origin))->toThrow(IdentityUnavailable::class);
})->with([
    [null], [''], [1], ['http://hub.example.test'], ['HTTPS://hub.example.test'], ['https://hub.example.test/'], ['https://hub.example.test/x'],
    ['https://hub.example.test?x'], ['https://hub.example.test#x'], ['https://user@hub.example.test'], ['https://*.example.test'],
    ['https://hub.example.test.'], ['https://hub.example.test:443'], ['https://hub.example.test:0'], ['https://hub.example.test:08443'],
    ['https://hub.example.test:65536'], ['https://hub.example.test:'], ['https://[::1]'], ["https://hub.example.test\n"], [' https://hub.example.test'],
    ['https://hub_x.example.test'], ['https://-hub.example.test'], ['https://hub..example.test'],
]);

// Only development and testing exist in this build; the refusal is proven directly, for the mode that comes next.
it('accepts local hosts only in development and testing', function (string $origin): void {
    $normalize = new ReflectionMethod(IdentityConfiguration::class, 'normalizedOrigin');
    $prealpha = Mode::Prealpha;
    expect($normalize->invoke(null, $origin, $prealpha, Schemas::validator()))->toBeNull()
        ->and($normalize->invoke(null, 'https://hub.example.test', $prealpha, Schemas::validator()))->toBe('https://hub.example.test')
        ->and(identityWith('testing', $origin)->issuerOrigin)->toBe($origin);
})->with(['https://localhost', 'https://x.localhost:8443', 'https://127.0.0.1', 'https://10.0.0.1', 'https://2130706433', 'https://0x7f000001']);

it('refuses an identity without a usable mode, name or source link', function (string $mode, mixed $name, mixed $source): void {
    expect(fn () => identityWith($mode, 'https://hub.example.test', $name, $source))->toThrow(IdentityUnavailable::class);
})->with([
    ['production', 'Hub', 'https://code.example.test'],
    ['prealpha', 'Hub', 'https://code.example.test'],
    ['other', 'Hub', 'https://code.example.test'],
    ['development', null, 'https://code.example.test'],
    ['development', ' ', 'https://code.example.test'],
    ['development', "\xFF", 'https://code.example.test'],
    ['development', 'Hub', null],
    ['development', 'Hub', 'http://code.example.test'],
]);

it('requires verified TLS for a database that is not local', function (mixed $host, mixed $mode, bool $accepted): void {
    expect(DatabaseTransport::refusalReason($host, $mode) === null)->toBe($accepted);
})->with([
    ['127.0.0.1', 'prefer', true], ['localhost', null, true], ['::1', 'disable', true], ['/var/run/postgresql', 'prefer', true],
    ['db.example.test', 'verify-full', true],
    ['db.example.test', 'require', false], ['db.example.test', 'verify-ca', false], ['db.example.test', null, false],
    ['localhost,db.example.test', 'prefer', false], ['/socket,db.example.test', 'prefer', false], ['127.0.0.1.example.test', 'prefer', false],
    [['127.0.0.1', 'db.example.test'], 'prefer', false], [null, 'prefer', false],
]);
