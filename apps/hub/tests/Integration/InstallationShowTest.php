<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Tests\Support\Hub;

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @return array{int, list<string>} */
function shown(): array
{
    $code = Artisan::call('signport:installation:show');

    return [$code, explode("\n", trim(Artisan::output()))];
}

/** RFC 7638, computed here from the published members and nothing of the application. */
function rfc7638(string $x, string $y): string
{
    $members = json_encode(['crv' => 'P-256', 'kty' => 'EC', 'x' => $x, 'y' => $y], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

    return rtrim(strtr(base64_encode(hash('sha256', $members, true)), '+/', '-_'), '=');
}

it('shows the identity and exactly the published keys with their state and thumbprint', function (): void {
    $second = Hub::generate();
    Hub::must('signport:keys:rotate', ['kid' => $second]);
    $pending = Hub::generate();
    $revoked = Hub::generate();
    Hub::must('signport:keys:revoke', ['kid' => $revoked, '--force' => true]);
    $installation = DB::selectOne('SELECT instance_id FROM installation');

    [$code, $lines] = shown();
    $published = $this->get(Hub::ORIGIN.'/.well-known/jwks.json')->assertOk()->json('keys');

    $expected = [];
    $states = [$this->kid => 'verify_only', $second => 'active', $pending => 'pending'];
    foreach ($published as $jwk) {
        $expected[] = "key {$jwk['kid']} {$states[$jwk['kid']]} ".rfc7638($jwk['x'], $jwk['y']);
    }
    expect($code)->toBe(0)
        ->and(array_slice($lines, 0, 3))->toBe(["instance_id {$installation->instance_id}", 'issuer '.Hub::ORIGIN, 'name Test Hub'])
        ->and(array_slice($lines, 3))->toEqualCanonicalizing($expected)
        ->and(count($expected))->toBe(3);
});

it('changes nothing and discloses nothing private', function (): void {
    $files = $this->hub->snapshot();
    $counts = fn (): array => [
        DB::selectOne('SELECT count(*) AS n FROM audit_events')->n,
        DB::select('SELECT kid, status FROM authorization_signing_keys ORDER BY kid'),
        DB::selectOne('SELECT key_generation FROM installation')->key_generation,
    ];
    $before = $counts();

    [$code, $lines] = shown();
    $output = implode("\n", $lines);

    expect($code)->toBe(0)->and($this->hub->snapshot())->toBe($files)->and($counts())->toEqual($before)
        ->and($output)->not->toContain($this->hub->directory)->not->toContain('PRIVATE');
});

it('prints no identity when no key can be published', function (): void {
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--force' => true]);

    [$code, $lines] = shown();

    expect($code)->not->toBe(0)->and(implode("\n", $lines))->not->toContain('instance_id')->not->toMatch('/^key /m');
});

it('computes the thumbprint the native host pins for the shared fixture key', function (): void {
    $vectors = json_decode((string) file_get_contents(base_path('../../packages/protocol/fixtures/v1/crypto/authorization-jws.vectors.json')), true, 64, JSON_THROW_ON_ERROR);
    $jwk = StrictJson::decode((string) json_encode($vectors['trust']['jwks']['keys'][0]), JsonProfile::generic(4096));
    assert($jwk instanceof JsonObject);

    expect(Es256PublicKey::fromJwk($jwk, app(SchemaValidator::class))->thumbprint())->toBe('ltsY7Pky6NFQknrS3VNuMHbMkODJg7uRiWy_8ojRCtM');
});
