<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Middleware\RequireRecordedDeployment;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use Illuminate\Support\Facades\DB;
use Tests\Support\Hub;

const JWKS = Hub::ORIGIN.'/.well-known/jwks.json';
const INSTANCE = Hub::ORIGIN.'/api/v1/instance';

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** Whether a body satisfies a Protocol schema. */
function satisfies(string $schema, string $body): bool
{
    return app(SchemaValidator::class)->accepts($schema, StrictJson::decode($body, JsonProfile::generic(65536)));
}

it('publishes the key set by contract', function (): void {
    $pending = Hub::generate();
    $response = $this->get(JWKS)->assertOk();
    $body = (string) $response->getContent();

    expect(satisfies('authorization/jwks.schema.json', $body))->toBeTrue()
        ->and(array_column($response->json('keys'), 'kid'))->toEqualCanonicalizing([$this->kid, $pending])
        ->and($response->headers->get('Content-Type'))->toBe('application/json')
        ->and($response->headers->get('Cache-Control'))->toBe('max-age=300, public')
        ->and($response->headers->get('Access-Control-Allow-Origin'))->toBe('*')
        ->and($response->headers->get('ETag'))->toBe('"'.hash('sha256', $body).'"')
        ->and($response->headers->getCookies())->toBe([]);
    foreach ($response->json('keys') as $jwk) {
        expect(array_keys($jwk))->toEqualCanonicalizing(['kty', 'crv', 'x', 'y', 'kid', 'use', 'alg']);
    }
});

it('revalidates with a strong ETag that follows the key set', function (): void {
    $etag = (string) $this->get(JWKS)->headers->get('ETag');
    $cached = $this->get(JWKS, ['If-None-Match' => $etag]);
    expect($cached->getStatusCode())->toBe(304)->and($cached->getContent())->toBe('')->and($cached->headers->get('ETag'))->toBe($etag);
    Hub::generate();
    $this->get(JWKS, ['If-None-Match' => $etag])->assertOk();
});

it('fails closed when the keyring cannot answer, while the instance still does (AC-49)', function (Closure $damage): void {
    $damage($this->hub, $this->kid);
    $response = $this->get(JWKS)->assertStatus(503)->assertJsonPath('code', 'SERVICE_UNAVAILABLE');
    expect((string) $response->headers->get('Cache-Control'))->not->toContain('public')
        ->and((string) $response->getContent())->not->toContain($this->hub->directory);
    $this->get(INSTANCE)->assertOk();
})->with('unreadable');

it('answers 503 without a publishable key', function (): void {
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--force' => true]);
    $this->get(JWKS)->assertStatus(503);
    $this->get(INSTANCE)->assertOk();
});

it('answers 503 when the stored public key is not the registered one', function (): void {
    DB::unprepared('ALTER TABLE authorization_signing_keys DISABLE TRIGGER USER');
    DB::update("UPDATE authorization_signing_keys SET jwk_thumbprint = repeat('A', 43)");
    $this->get(JWKS)->assertStatus(503);
});

it('answers 503 when the database is unreachable', function (): void {
    config()->set('database.connections.pgsql.port', 1);
    DB::purge();
    try {
        $this->get(JWKS)->assertStatus(503);
        $this->get(INSTANCE)->assertStatus(503)->assertJsonPath('code', 'SERVICE_UNAVAILABLE');
        // The deployment check answers first; past it, the identity itself still reports the database as unavailable.
        $this->withoutMiddleware(RequireRecordedDeployment::class);
        $this->get(JWKS)->assertStatus(503);
        $this->get(INSTANCE)->assertStatus(503)->assertJsonPath('code', 'SERVICE_UNAVAILABLE');
    } finally {
        config()->set('database.connections.pgsql.port', getenv('DB_PORT') ?: '5432');
        DB::purge();
    }
});

it('answers 503 when the keys cannot be read', function (): void {
    DB::statement('DROP TABLE authorization_signing_keys CASCADE');
    $this->get(JWKS)->assertStatus(503)->assertJsonPath('code', 'SERVICE_UNAVAILABLE');
});

it('describes the instance from the configuration, by contract', function (): void {
    $response = $this->get(INSTANCE)->assertOk();
    expect(satisfies('authorization/api.schema.json#/$defs/Instance', (string) $response->getContent()))->toBeTrue()
        ->and($response->json('issuer'))->toBe(Hub::ORIGIN)
        ->and($response->json('jwks_uri'))->toBe(JWKS);
});

it('is unavailable until initialized', function (): void {
    Hub::must('db:wipe', ['--force' => true]);
    Hub::must('migrate', ['--force' => true]);
    $this->get(INSTANCE)->assertStatus(503);
    $this->get(JWKS)->assertStatus(503);
});

it('answers only under its own host', function (string $url): void {
    $this->get($url)->assertNotFound()->assertJsonPath('code', 'NOT_FOUND');
})->with(['https://evil.example.test/api/v1/instance', 'https://hub.example.test.evil.test/.well-known/jwks.json', 'https://hub.example.test:8443/api/v1/instance', 'https://127.0.0.1/api/v1/instance']);

it('ignores forwarding headers except the client address from a listed proxy', function (): void {
    config()->set('signport.public_requests_per_minute', 1);
    $ask = fn (string $client, string ...$headers) => $this->get(INSTANCE, ['X-Forwarded-For' => $client, 'X-Forwarded-Host' => 'evil.example.test', ...$headers]);
    $ask('192.0.2.1')->assertOk()->assertJsonPath('issuer', Hub::ORIGIN);
    $ask('192.0.2.2')->assertStatus(429)->assertJsonPath('code', 'RATE_LIMITED');

    config()->set('signport.trusted_proxies', 'PRIVATE_SUBNETS');
    $ask('192.0.2.3')->assertStatus(429);
    config()->set('signport.trusted_proxies', '10.0.0.1, 127.0.0.1');
    $ask('192.0.2.4')->assertOk();
    $ask('2001:db8::1')->assertOk();
    $ask('2001:db8::2')->assertStatus(429);
    $ask('2001:db8:0:1::1')->assertOk();
    $ask('::ffff:192.0.2.11')->assertOk();
    $ask('::ffff:192.0.2.12')->assertOk();
    $ask('::ffff:192.0.2.12')->assertStatus(429);
    $ask('192.0.2.4')->assertStatus(429);
});

it('has no other method', function (): void {
    $this->postJson(JWKS)->assertNotFound();
    $this->deleteJson(INSTANCE)->assertNotFound();
    foreach ([JWKS, INSTANCE, Hub::ORIGIN.'/nope'] as $url) {
        $this->optionsJson($url)->assertNotFound()->assertJsonPath('code', 'NOT_FOUND');
    }
});
