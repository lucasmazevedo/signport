<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use Illuminate\Support\Facades\DB;
use Tests\Support\Consumption;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Node;
use Tests\Support\TransportFixture;
use Tests\TestCase;

uses(TestCase::class);

/** AC-11: the reference consumer over a Hub-issued token and the Hub's real consume responses. */
beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('consumer');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
    $this->issued = Consumption::issued($this->domain);
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @return array<string, mixed> what the host holds before it consumes: nothing from the issuance but the token */
function host(Consumption $issued): array
{
    $claims = $issued->claims();
    $jwks = test()->getJson(Hub::ORIGIN.'/.well-known/jwks.json')->assertOk()->json();

    return [
        'jws' => $issued->jws,
        'ctx' => [
            'trust' => ['issuer' => Hub::ORIGIN, 'instance_id' => DB::scalar('SELECT instance_id FROM installation'), 'jwks' => $jwks,
                'max_ttl_seconds' => 600, 'clock_skew_seconds' => 30],
            'now' => $claims['nbf'],
            'senderOrigin' => Hub::ORIGIN,
            'command' => ['attemptId' => $claims['attempt_id'], 'signedAttributesDigestB64' => $claims['signed_attributes_digest_b64'],
                'digestAlgorithm' => $claims['digest_algorithm'], 'signatureAlgorithm' => $claims['signature_algorithm'],
                'certificateSha256' => $claims['certificate_sha256']],
        ],
        'fingerprint' => $claims['certificate_sha256'], 'wallSeconds' => $claims['nbf'], 'sinceResponseMs' => 10, 'response' => null,
    ];
}

/** @return array{status: int, body: string, elapsedMs: int} */
function respond(int $status, array|string $body, int $elapsed = 50): array
{
    return ['status' => $status, 'body' => is_string($body) ? $body : (string) json_encode($body), 'elapsedMs' => $elapsed];
}

it('signs exactly once on the real Hub response, and not again on the replay refusal', function (): void {
    $host = host($this->issued);
    $sent = Node::ask('consume', [$host])[0]['sent'][0];
    expect($sent)->toBe($this->issued->body());

    $first = $this->postJson(Hub::ORIGIN.'/api/v1/local/authorizations/consume', $sent)->assertOk();
    $second = $this->postJson(Hub::ORIGIN.'/api/v1/local/authorizations/consume', $sent)->assertStatus(409);
    [$signed, $replayed] = Node::ask('consume', [
        [...$host, 'response' => respond(200, (string) $first->getContent())],
        [...$host, 'response' => respond(409, (string) $second->getContent())],
    ]);

    expect($signed)->toBe(['result' => 'signed', 'sent' => [$sent], 'signatures' => 1])
        ->and($replayed['result'])->toBe('REPLAY')->and($replayed['signatures'])->toBe(0);
});

it('never signs on anything but a timely, valid and matching success', function (): void {
    $host = host($this->issued);
    $claims = $this->issued->claims();
    $success = ['authorization_id' => $this->issued->authorization, 'attempt_id' => $claims['attempt_id'], 'jti' => $claims['jti'],
        'status' => 'consumed', 'consumed_at' => gmdate('Y-m-d\TH:i:s\Z', $claims['nbf'])];
    $error = static fn (string $code, bool $retryable = false): array => ['code' => $code, 'message' => 'm',
        'correlation_id' => '01936f3c-0000-7000-8000-000000000001', 'retryable' => $retryable];
    $failed = 'AUTHORIZATION_CONSUME_FAILED';
    $cases = [
        'no answer' => [['response' => null], $failed],
        'late 200' => [['response' => respond(200, $success, 10_001)], $failed],
        'not JSON' => [['response' => respond(200, '<html>')], $failed],
        'duplicate member' => [['response' => respond(200, '{"status":"consumed",'.substr((string) json_encode($success), 1))], $failed],
        'extra member' => [['response' => respond(200, [...$success, 'extra' => 1])], $failed],
        'not consumed' => [['response' => respond(200, [...$success, 'status' => 'issued'])], $failed],
        'another attempt' => [['response' => respond(200, [...$success, 'attempt_id' => $claims['jti']])], $failed],
        'another jti' => [['response' => respond(200, [...$success, 'jti' => $claims['attempt_id']])], $failed],
        'created, not ok' => [['response' => respond(201, $success)], $failed],
        'server error' => [['response' => respond(500, $error('INTERNAL_ERROR'))], $failed],
        'unavailable, claiming retryable' => [['response' => respond(503, $error('SERVICE_UNAVAILABLE', true))], $failed],
        'code not declared for the status' => [['response' => respond(409, $error('AUTHORIZATION_EXPIRED'))], $failed],
        'rate limited' => [['response' => respond(429, $error('RATE_LIMITED', true))], $failed],
        'invalid' => [['response' => respond(401, $error('AUTHORIZATION_INVALID'))], 'AUTHORIZATION_INVALID'],
        'revoked' => [['response' => respond(409, $error('AUTHORIZATION_REVOKED'))], 'AUTHORIZATION_REVOKED'],
        'attempt not active' => [['response' => respond(409, $error('ATTEMPT_NOT_ACTIVE'))], 'AUTHORIZATION_REVOKED'],
        'expired' => [['response' => respond(410, $error('AUTHORIZATION_EXPIRED'))], 'AUTHORIZATION_EXPIRED'],
        'certificate changed on reread' => [['response' => respond(200, $success), 'fingerprint' => str_repeat('0', 64)], $failed],
        'past exp with skew' => [['response' => respond(200, $success), 'wallSeconds' => $claims['exp'] + 30], $failed],
        'paused before signing' => [['response' => respond(200, $success), 'sinceResponseMs' => 5_001], $failed],
    ];

    $answers = Node::ask('consume', array_map(static fn (array $case): array => [...$host, ...$case[0]], array_values($cases)));

    foreach (array_keys($cases) as $index => $name) {
        expect([$answers[$index]['result'], $answers[$index]['signatures'], count($answers[$index]['sent'])])
            ->toBe([$cases[$name][1], 0, 1], $name);
    }
    // The same inputs with nothing wrong do sign, so each refusal above is the one change.
    expect(Node::ask('consume', [[...$host, 'response' => respond(200, $success)]])[0]['signatures'])->toBe(1);
});

it('does not even consume a token it cannot verify', function (): void {
    $host = host($this->issued);
    $host['ctx']['senderOrigin'] = 'https://other.example.test';

    expect(Node::ask('consume', [$host])[0])->toBe(['result' => 'ORIGIN_DENIED', 'sent' => [], 'signatures' => 0]);
});
