<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\LocalAuthorization\IssueAuthorization;
use Illuminate\Support\Facades\DB;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Issuance;
use Tests\Support\Node;
use Tests\Support\TransportFixture;
use Tests\TestCase;

uses(TestCase::class);

/** AC-06 for what the Hub actually issues: the Protocol reference verifier, trusting only the published JWKS. */
beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    $this->domain = Domain::tenant('interop');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
});

afterEach(function (): void {
    $this->hub->destroy();
});

it('issues an authorization that the reference host verifier accepts', function (): void {
    $attempt = Issuance::consented($this->domain);
    $jws = json_decode(app(IssueAuthorization::class)->issue($this->domain->user, $attempt, null), true)['jws'];
    // What the host knows independently of the token: the published trust and the command it was asked to sign.
    $jwks = $this->getJson(Hub::ORIGIN.'/.well-known/jwks.json')->assertOk()->json();
    $prepared = DB::selectOne('SELECT p.*, a.origin, a.certificate_sha256 AS certificate FROM engine_preparations p '
        .'JOIN signing_attempts a ON a.id = p.attempt_id WHERE p.attempt_id = ?', [$attempt]);
    $context = [
        'trust' => ['issuer' => Hub::ORIGIN, 'instance_id' => DB::scalar('SELECT instance_id FROM installation'), 'jwks' => $jwks,
            'max_ttl_seconds' => 600, 'clock_skew_seconds' => 30],
        'now' => (int) DB::scalar('SELECT floor(extract(epoch FROM clock_timestamp()))::bigint'),
        'senderOrigin' => $prepared->origin,
        'command' => ['attemptId' => $attempt, 'signedAttributesDigestB64' => $prepared->signed_attributes_digest_b64,
            'digestAlgorithm' => $prepared->digest_algorithm, 'signatureAlgorithm' => $prepared->signature_algorithm,
            'certificateSha256' => $prepared->certificate],
    ];
    $otherCommand = $context;
    $otherCommand['command']['certificateSha256'] = str_repeat('e', 64);

    expect(Node::ask('verify', [['jws' => $jws, 'ctx' => $context], ['jws' => $jws, 'ctx' => $otherCommand]]))
        ->toBe(['valid', 'AUTHORIZATION_INVALID: command binding']);
});
