<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Domain\Refusal;
use App\Domain\Signatures\LaboratorySelection;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\SelectionJwsSigner;
use App\Infrastructure\Cryptography\Jws\SelectionJwsVerifier;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use Illuminate\Support\Facades\DB;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\TransportFixture;

// The laboratory composition: a real signer and verifier, a scripted Engine and bytes that are no certificate.

const LSL_DER = "\x30\x03\x02\x01\x01";

beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    config()->set('signport.console_origin', 'https://console.example.test');
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
    $this->request = $this->a->request();
    $this->engine = TransportFixture::fresh();
});

afterEach(function (): void {
    $this->hub->destroy();
});

function lslSelection(): LaboratorySelection
{
    $settings = new EngineSettings(TransportFixture::get()->url(), 'synthetic-token-0123456789abcdefghijklmnop', Mode::Testing);
    $client = new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings, static fn (float $seconds) => null);

    return new LaboratorySelection(DB::connection(), app(InstallationIdentity::class), app(OperatingMode::class), app(TenantContext::class),
        app('config'), app(SelectionJwsSigner::class), new CertificateInspector($client), app(AuditRecorder::class));
}

/** @return array<string, mixed> */
function lslPayload(string $compact): array
{
    return json_decode((string) base64_decode(strtr(explode('.', $compact)[1], '-_', '+/')), true, 8, JSON_THROW_ON_ERROR);
}

function lslDescribes(TransportFixture $engine, string $sha256): void
{
    $engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => json_encode([
        'certificate_sha256' => $sha256, 'subject' => 'S', 'issuer' => 'I', 'serial_number_hex' => '01',
        'not_before' => '2029-01-01T00:00:00Z', 'not_after' => '2031-01-01T00:00:00Z',
        'key' => ['algorithm' => 'RSA', 'size_bits' => 2048], 'key_usage' => ['digitalSignature'],
    ])]]);
}

function lslRefusal(Closure $action): ?Refusal
{
    try {
        $action();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

function lslNothingAccepted(): void
{
    expect(DB::table('selection_receipts')->count())->toBe(0)
        ->and(DB::table('selection_authorizations')->where('status', 'accepted')->count())->toBe(0);
}

it('signs what the Hub holds about the request, verifiable by the real verifier', function (): void {
    $selection = lslSelection();
    $compact = $selection->issue($this->a->user, $this->request);
    $key = $selection->publicKey();
    (new SelectionJwsVerifier(app(SchemaValidator::class)))->verify($compact, static fn (string $kid): ?Es256PublicKey => $kid === $key->kid ? $key : null);
    $row = DB::selectOne('SELECT jti, instance_id, document_version_id, extract(epoch FROM issued_at)::bigint AS iat, extract(epoch FROM expires_at)::bigint AS exp FROM selection_authorizations');

    expect(lslPayload($compact))->toEqual([
        'iss' => Hub::ORIGIN, 'aud' => 'org.signport.nativehost', 'iat' => (int) $row->iat, 'nbf' => (int) $row->iat, 'exp' => (int) $row->exp,
        'jti' => $row->jti, 'instance_id' => $row->instance_id, 'transaction_id' => $this->request,
        'document' => ['document_id' => $this->a->document, 'version_id' => $row->document_version_id],
        'origin' => Hub::ORIGIN, 'purpose' => 'select-signing-certificate', 'disclosure' => 'leaf-and-intermediates',
        'key_policy' => ['digest_algorithms' => ['SHA-256'], 'signature_algorithms' => ['RSA_PKCS1_V1_5']],
        'consent' => ['document_title' => 'Laudo', 'locale' => 'pt-BR'],
    ])
        ->and($this->engine->log())->toBe([]);
});

it('keeps of a receipt only the digest the Hub computed, once', function (): void {
    $selection = lslSelection();
    $jti = lslPayload($selection->issue($this->a->user, $this->request))['jti'];
    lslDescribes($this->engine, hash('sha256', LSL_DER));
    $receive = fn () => $selection->receive($this->a->user, $this->request, $jti, base64_encode(LSL_DER), [base64_encode(LSL_DER)]);
    $receive();

    expect((array) DB::table('selection_receipts')->sole())->toEqual([
        'jti' => $jti, 'tenant_id' => $this->a->tenant, 'signing_request_id' => $this->request, 'certificate_sha256' => hash('sha256', LSL_DER),
        'kid' => null,
    ])
        ->and(DB::table('selection_authorizations')->value('status'))->toBe('accepted')
        ->and(lslRefusal($receive))->toBe(Refusal::Conflict)
        ->and($this->engine->log())->toHaveCount(1);
});

it('asks the Engine nothing for who may not have the selection accepted', function (): void {
    $selection = lslSelection();
    $jti = lslPayload($selection->issue($this->a->user, $this->request))['jti'];
    $receive = fn (string $user) => lslRefusal(fn () => $selection->receive($user, $this->request, $jti, base64_encode(LSL_DER), []));

    expect($receive($this->b->user))->toBe(Refusal::NotFound)
        ->and(DB::transaction(fn () => $receive($this->a->user)))->toBe(Refusal::Conflict);
    DB::table('signing_requests')->where('id', $this->request)->update(['status' => 'cancelled']);
    expect($receive($this->a->user))->toBe(Refusal::Conflict)
        ->and($this->engine->log())->toBe([]);
    lslNothingAccepted();
});

it('binds nothing the Engine does not describe as the same bytes', function (): void {
    $selection = lslSelection();
    $jti = lslPayload($selection->issue($this->a->user, $this->request))['jti'];
    lslDescribes($this->engine, str_repeat('0', 64));

    expect(fn () => $selection->receive($this->a->user, $this->request, $jti, base64_encode(LSL_DER), []))
        ->toThrow(fn (CertificateRefused $e) => $e->reason === 'fingerprint_mismatch')
        ->and(fn () => $selection->receive($this->a->user, $this->request, $jti, base64_encode(LSL_DER), array_fill(0, 11, base64_encode(LSL_DER))))
        ->toThrow(CertificateRefused::class)
        ->and($this->engine->log())->toHaveCount(1);
    lslNothingAccepted();
});

it('exists in testing mode only', function (?string $mode): void {
    config()->set('signport.operating_mode', $mode);

    expect(lslRefusal(fn () => lslSelection()))->toBe(Refusal::Unavailable);
})->with(['development', 'production', 'prealpha', null]);

it('shows a title as one short line without control or direction characters', function (string $label, string $shown): void {
    expect(LaboratorySelection::title($label))->toBe($shown);
})->with([
    'plain' => ['Laudo', 'Laudo'],
    'bidirectional and zero width' => ["a\u{202E}b\u{2066}c\u{200B}d\u{FEFF}", 'abcd'],
    'control and line breaks' => ["a\r\nb\u{0000}c\u{2028}d\u{0085}e", 'a b c d e'],
    'nothing visible' => ["\u{200B}\t ", 'Documento'],
    'not UTF-8' => ["\xFF", 'Documento'],
    'too long' => [str_repeat('á', 300), str_repeat('á', 200)],
]);
