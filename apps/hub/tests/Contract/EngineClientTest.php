<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\Mode;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use App\Infrastructure\Engine\Dto\CertificateInfo;
use App\Infrastructure\Engine\Dto\CreatePreparationRequest;
use App\Infrastructure\Engine\Dto\Preparation;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Engine\ReplyKind;
use App\Infrastructure\Engine\TransportFailure;
use App\Infrastructure\Engine\TransportFailureKind;
use Tests\Support\TransportFixture;

/**
 * A4a: the typed client over the scripted fixture. The scripted answers are the declared contract and its violations;
 * the real Engine is exercised in EngineContractTest.
 */
const EC_UUID = '01936f3c-0000-7000-8000-000000000007';
const EC_PREPARATION = '01936f3c-0000-7000-8000-0000000000aa';
const EC_KEY = 'att-01936f3c000070008000000000000004';

/** @var list<float> */
$GLOBALS['ec_sleeps'] = [];

function ecClient(): EngineClient
{
    $fixture = TransportFixture::get();
    $settings = new EngineSettings($fixture->url(), 'synthetic-token-0123456789abcdefghijklmnop', Mode::Testing);
    $GLOBALS['ec_sleeps'] = [];

    return new EngineClient(
        new EngineTransport($settings),
        app(SchemaValidator::class),
        $settings,
        function (float $seconds): void {
            $GLOBALS['ec_sleeps'][] = $seconds;
        },
    );
}

function ecDeadline(float $seconds = 30.0): MonotonicDeadline
{
    return new MonotonicDeadline($seconds);
}

function ecRequest(): CreatePreparationRequest
{
    $der = base64_encode("\x30\x03\x02\x01\x01");

    return new CreatePreparationRequest(EC_UUID, 'originals/'.EC_UUID.'/'.EC_UUID.'.pdf', hash('sha256', 'pdf'), $der, [$der],
        'icpbr-pades-rb', 'SHA-256', 'RSA_PKCS1_V1_5', '2030-01-01T00:00:00Z');
}

function ecPreparation(array $override = []): string
{
    return json_encode([...[
        'preparation_id' => EC_PREPARATION, 'status' => 'prepared', 'document_version_id' => EC_UUID,
        'document_sha256' => hash('sha256', 'pdf'), 'byte_range_digest_b64' => base64_encode(hash('sha256', 'a', true)),
        'signed_attributes_digest_b64' => base64_encode(hash('sha256', 'b', true)), 'digest_algorithm' => 'SHA-256',
        'signature_algorithm' => 'RSA_PKCS1_V1_5', 'certificate_sha256' => hash('sha256', 'c'), 'policy' => 'icpbr-pades-rb',
        'created_at' => '2029-12-31T23:00:00Z', 'expires_at' => '2030-01-01T00:00:00Z',
    ], ...$override]);
}

function ecError(string $code, string $message = 'refused'): string
{
    return json_encode(['code' => $code, 'message' => $message, 'correlation_id' => '{{correlation_id}}', 'retryable' => false]);
}

function ecCreate(array $responses): TransportFixture
{
    $fixture = TransportFixture::fresh();
    $fixture->script('POST', '/v1/pdf/preparations', $responses);

    return $fixture;
}

it('serializes the creation request canonically and sends the stable key', function (): void {
    $fixture = ecCreate([['status' => 201, 'body' => ecPreparation()]]);
    $request = ecRequest();

    $reply = ecClient()->createPreparation($request, EC_KEY, ecDeadline());

    expect($reply->kind)->toBe(ReplyKind::Success)->and($reply->status)->toBe(201);
    $preparation = $reply->value;
    expect($preparation)->toBeInstanceOf(Preparation::class)->and($preparation->preparationId)->toBe(EC_PREPARATION);
    $log = $fixture->log();
    expect($log)->toHaveCount(1)
        ->and($log[0]['body'])->toBe($request->canonicalJson())
        ->and($log[0]['headers']['idempotency-key'])->toBe([EC_KEY])
        ->and($log[0]['headers']['x-correlation-id'])->toBe([$reply->correlationId])
        ->and($request->bodySha256())->toBe(hash('sha256', $request->canonicalJson()));
});

it('classifies every kind of answer to a creation', function (array $answer, ReplyKind $kind): void {
    ecCreate([$answer]);

    $reply = ecClient()->createPreparation(ecRequest(), EC_KEY, ecDeadline());

    expect($reply->kind)->toBe($kind)->and($reply->value)->toBe($kind === ReplyKind::Success ? $reply->value : null);
})->with([
    'declared 201' => [['status' => 201, 'body' => ecPreparation()], ReplyKind::Success],
    'undeclared 200' => [['status' => 200, 'body' => ecPreparation()], ReplyKind::Undeclared],
    'undeclared 202' => [['status' => 202, 'body' => ecPreparation()], ReplyKind::Undeclared],
    'undeclared 204' => [['status' => 204], ReplyKind::Undeclared],
    'redirect' => [['status' => 302, 'headers' => ['Location' => '/x']], ReplyKind::Undeclared],
    'undeclared 404' => [['status' => 404, 'body' => '{}'], ReplyKind::Undeclared],
    '201 with a missing field' => [['status' => 201, 'body' => '{"preparation_id":"'.EC_PREPARATION.'"}'], ReplyKind::Invalid],
    '201 with an extra field' => [['status' => 201, 'body' => ecPreparation(['extra' => 1])], ReplyKind::Invalid],
    '201 with a wrong status value' => [['status' => 201, 'body' => ecPreparation(['status' => 'done'])], ReplyKind::Invalid],
    '201 with a bad digest' => [['status' => 201, 'body' => ecPreparation(['byte_range_digest_b64' => 'AAAA'])], ReplyKind::Invalid],
    '201 with year 0000' => [['status' => 201, 'body' => ecPreparation(['expires_at' => '0000-01-01T00:00:00Z'])], ReplyKind::Invalid],
    '201 with an impossible date' => [['status' => 201, 'body' => ecPreparation(['expires_at' => '2030-02-31T00:00:00Z'])], ReplyKind::Invalid],
    '201 with a duplicate member' => [['status' => 201, 'body' => substr(ecPreparation(), 0, -1).',"status":"prepared"}'], ReplyKind::Invalid],
    '201 that is not JSON' => [['status' => 201, 'body' => 'not json'], ReplyKind::Invalid],
    '201 that is an array' => [['status' => 201, 'body' => '[]'], ReplyKind::Invalid],
    '201 with another media type' => [['status' => 201, 'body' => ecPreparation(), 'headers' => ['Content-Type' => 'text/plain']], ReplyKind::Invalid],
    '201 with a large integer' => [['status' => 201, 'body' => str_replace('"prepared"', '1e999', ecPreparation())], ReplyKind::Invalid],
    '409 IDEMPOTENCY_CONFLICT' => [['status' => 409, 'body' => ecError('IDEMPOTENCY_CONFLICT')], ReplyKind::Rejected],
    '422 DOCUMENT_HASH_MISMATCH' => [['status' => 422, 'body' => ecError('DOCUMENT_HASH_MISMATCH')], ReplyKind::Rejected],
    '503 SERVICE_UNAVAILABLE' => [['status' => 503, 'body' => ecError('SERVICE_UNAVAILABLE')], ReplyKind::Rejected],
    '429 with a valid body' => [['status' => 429, 'headers' => ['Retry-After' => '7'], 'body' => ecError('RATE_LIMITED')], ReplyKind::Rejected],
    '500 that is not an HttpError' => [['status' => 500, 'body' => '{"error":"boom"}'], ReplyKind::Invalid],
    '503 from a proxy' => [['status' => 503, 'body' => '<html>', 'headers' => ['Content-Type' => 'text/html']], ReplyKind::Invalid],
    'an unknown error code' => [['status' => 422, 'body' => ecError('SOMETHING_ELSE')], ReplyKind::Invalid],
    'an error naming another correlation' => [['status' => 422, 'body' => json_encode(['code' => 'CONFLICT', 'message' => 'x',
        'correlation_id' => '01936f3c-0000-7000-8000-0000000000ff', 'retryable' => false])], ReplyKind::Invalid],
]);

it('reports Retry-After as delta seconds only', function (): void {
    ecCreate([['status' => 429, 'headers' => ['Retry-After' => '7'], 'body' => ecError('RATE_LIMITED')]]);
    expect(ecClient()->createPreparation(ecRequest(), EC_KEY, ecDeadline())->retryAfterSeconds)->toBe(7.0);

    ecCreate([['status' => 429, 'headers' => ['Retry-After' => 'Wed, 21 Oct 2099 07:28:00 GMT'], 'body' => ecError('RATE_LIMITED')]]);
    expect(ecClient()->createPreparation(ecRequest(), EC_KEY, ecDeadline())->retryAfterSeconds)->toBeNull();
});

it('sends a state-changing call once and never retries it', function (): void {
    $fixture = ecCreate([['status' => 503, 'body' => ecError('SERVICE_UNAVAILABLE')], ['status' => 201, 'body' => ecPreparation()]]);
    expect(ecClient()->createPreparation(ecRequest(), EC_KEY, ecDeadline())->kind)->toBe(ReplyKind::Rejected);
    expect($fixture->log())->toHaveCount(1);

    $fixture = ecCreate([['reset' => true], ['status' => 201, 'body' => ecPreparation()]]);
    expect(fn () => ecClient()->createPreparation(ecRequest(), EC_KEY, ecDeadline()))->toThrow(TransportFailure::class);
    expect($fixture->log())->toHaveCount(1);

    $fixture->script('DELETE', '/v1/pdf/preparations/'.EC_PREPARATION, [['status' => 503, 'body' => ecError('SERVICE_UNAVAILABLE')], ['status' => 200, 'body' => '{}']]);
    expect(ecClient()->cancelPreparation(EC_PREPARATION, ecDeadline())->kind)->toBe(ReplyKind::Rejected);
    expect(array_column($fixture->log(), 'method'))->toBe(['POST', 'DELETE']);
    expect($GLOBALS['ec_sleeps'])->toBe([]);
});

it('cancels a preparation and validates the answer', function (): void {
    $fixture = TransportFixture::fresh();
    $path = '/v1/pdf/preparations/'.EC_PREPARATION;
    $fixture->script('DELETE', $path, [['status' => 200, 'body' => json_encode(['preparation_id' => EC_PREPARATION, 'status' => 'cancelled'])]]);
    expect(ecClient()->cancelPreparation(EC_PREPARATION, ecDeadline())->succeeded())->toBeTrue();

    $fixture->script('DELETE', $path, [['status' => 200, 'body' => json_encode(['preparation_id' => EC_PREPARATION, 'status' => 'prepared'])]]);
    expect(ecClient()->cancelPreparation(EC_PREPARATION, ecDeadline())->kind)->toBe(ReplyKind::Invalid);

    $fixture->script('DELETE', $path, [['status' => 404, 'body' => ecError('NOT_FOUND')]]);
    expect(ecClient()->cancelPreparation(EC_PREPARATION, ecDeadline())->kind)->toBe(ReplyKind::Rejected);
    expect(fn () => ecClient()->cancelPreparation('../x', ecDeadline()))->toThrow(InvalidArgumentException::class);
});

it('retries a safe read at most twice, on 503 or 429 or a connect failure, within the deadline', function (): void {
    $fixture = TransportFixture::fresh();
    $path = '/v1/pdf/preparations/'.EC_PREPARATION;
    $busy = ['status' => 503, 'body' => ecError('SERVICE_UNAVAILABLE')];
    $fixture->script('GET', $path, [$busy, $busy, ['status' => 200, 'body' => ecPreparation()]]);
    expect(ecClient()->getPreparation(EC_PREPARATION, ecDeadline())->succeeded())->toBeTrue();
    expect($GLOBALS['ec_sleeps'])->toHaveCount(2);

    $fixture->script('GET', $path, [$busy, $busy, $busy, ['status' => 200, 'body' => ecPreparation()]]);
    expect(ecClient()->getPreparation(EC_PREPARATION, ecDeadline())->kind)->toBe(ReplyKind::Rejected);
    expect(array_count_values(array_column($fixture->log(), 'method'))['GET'])->toBe(3 + 3); // three sends each: one try and at most two retries

    // Retry-After beyond what is left of the deadline: no sleep, no further send.
    $fixture->script('GET', $path, [['status' => 429, 'headers' => ['Retry-After' => '60'], 'body' => ecError('RATE_LIMITED')], ['status' => 200, 'body' => ecPreparation()]]);
    $before = count($fixture->log());
    expect(ecClient()->getPreparation(EC_PREPARATION, ecDeadline(5.0))->kind)->toBe(ReplyKind::Rejected);
    expect($GLOBALS['ec_sleeps'])->toBe([])->and(count($fixture->log()) - $before)->toBe(1);

    // A timeout or a 404 is not retried.
    $fixture->script('GET', $path, [['status' => 404, 'body' => ecError('NOT_FOUND')], ['status' => 200, 'body' => ecPreparation()]]);
    $before = count($fixture->log());
    expect(ecClient()->getPreparation(EC_PREPARATION, ecDeadline())->kind)->toBe(ReplyKind::Rejected);
    expect(count($fixture->log()) - $before)->toBe(1);
});

it('validates readiness and capabilities', function (): void {
    $fixture = TransportFixture::fresh();
    $ready = json_encode(['status' => 'ready', 'checks' => ['storage' => 'ok', 'trust_bundle' => 'ok', 'state_store' => 'ok']]);
    $not = json_encode(['status' => 'not_ready', 'checks' => ['storage' => 'ok', 'trust_bundle' => 'failing', 'state_store' => 'ok']]);
    $fixture->script('GET', '/health/ready', [['status' => 200, 'body' => $ready], ['status' => 503, 'body' => $not], ['status' => 200, 'body' => $not], ['status' => 200, 'body' => '{}']]);
    expect(ecClient()->readiness(ecDeadline())->kind)->toBe(ReplyKind::Success)
        ->and(ecClient()->readiness(ecDeadline())->kind)->toBe(ReplyKind::NotReady)
        ->and(ecClient()->readiness(ecDeadline())->kind)->toBe(ReplyKind::Undeclared)
        ->and(ecClient()->readiness(ecDeadline())->kind)->toBe(ReplyKind::Invalid);

    $fixture->script('GET', '/v1/capabilities', [['status' => 200, 'body' => json_encode(['engine_version' => '0.1.0', 'api_version' => 'v1',
        'digest_algorithms' => ['SHA-256'], 'signature_algorithms' => ['RSA_PKCS1_V1_5'], 'policies' => ['icpbr-pades-rb'],
        'limits' => ['max_pdf_bytes' => 100, 'max_pdf_pages' => 10, 'preparation_ttl_seconds' => 600]])]]);
    $capabilities = ecClient()->capabilities(ecDeadline())->value;
    expect($capabilities->preparationTtlSeconds)->toBe(600)->and($capabilities->engineVersion)->toBe('0.1.0');
});

it('refuses a request that breaks the contract before sending it', function (): void {
    $fixture = TransportFixture::fresh();
    $der = base64_encode("\x30\x03\x02\x01\x01");
    $bad = new CreatePreparationRequest('not-a-uuid', 'x', 'y', $der, [$der], 'icpbr-pades-rb', 'SHA-256', 'RSA_PKCS1_V1_5', '2030-01-01T00:00:00Z');
    expect(fn () => ecClient()->createPreparation($bad, EC_KEY, ecDeadline()))->toThrow(InvalidArgumentException::class);
    expect(fn () => ecClient()->createPreparation(ecRequest(), 'short', ecDeadline()))->toThrow(InvalidArgumentException::class);
    expect(fn () => ecClient()->createPreparation(ecRequest(), EC_KEY, ecDeadline(), 'not-a-uuid'))->toThrow(InvalidArgumentException::class);
    expect($fixture->log())->toBe([]);
});

it('does not send when the operation budget is spent', function (): void {
    $fixture = ecCreate([['status' => 201, 'body' => ecPreparation()]]);
    expect(fn () => ecClient()->createPreparation(ecRequest(), EC_KEY, new MonotonicDeadline(0.0)))
        ->toThrow(fn (TransportFailure $e) => $e->kind === TransportFailureKind::BudgetExhausted);
    expect($fixture->log())->toBe([]);
});

it('inspects a certificate and binds the answer to the bytes asked about', function (): void {
    $fixture = TransportFixture::fresh();
    $der = "\x30\x03\x02\x01\x01";
    $b64 = base64_encode($der);
    $info = fn (string $sha) => json_encode(['certificate_sha256' => $sha, 'subject' => 'S', 'issuer' => 'I', 'serial_number_hex' => '01',
        'not_before' => '2029-01-01T00:00:00Z', 'not_after' => '2031-01-01T00:00:00Z', 'key' => ['algorithm' => 'RSA', 'size_bits' => 2048],
        'key_usage' => ['digitalSignature'], 'icp_brasil_holder_cpf' => '12345678909']);
    $fixture->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => $info(hash('sha256', $der))], ['status' => 200, 'body' => $info(str_repeat('0', 64))]]);

    $inspector = new CertificateInspector(ecClient());
    $facts = $inspector->inspect($b64, ecDeadline());
    expect($facts)->toBeInstanceOf(CertificateInfo::class)->and($facts->hasHolderCpf())->toBeTrue()
        ->and(print_r($facts, true).json_encode($facts->__debugInfo()))->not->toContain('12345678909');
    expect(fn () => $inspector->inspect($b64, ecDeadline()))->toThrow(fn (CertificateRefused $e) => $e->reason === 'fingerprint_mismatch');

    $fixture->script('POST', '/v1/certificates/inspect', [['status' => 422, 'body' => ecError('CERTIFICATE_INVALID')]]);
    expect(fn () => $inspector->inspect($b64, ecDeadline()))->toThrow(fn (CertificateRefused $e) => $e->reason === 'engine_rejected');
});

it('checks certificate encodings without parsing them', function (string $input, ?string $reason): void {
    if ($reason === null) {
        expect(CertificateInspector::der($input))->not->toBe('');

        return;
    }
    expect(fn () => CertificateInspector::der($input))->toThrow(fn (CertificateRefused $e) => $e->reason === $reason);
})->with([
    'valid short form' => [base64_encode("\x30\x03\x02\x01\x01"), null],
    'valid long form' => [base64_encode("\x30\x82\x01\x00".str_repeat("\x00", 256)), null],
    'empty' => ['', 'malformed_base64'],
    'url alphabet' => ['MAMCAQE_', 'malformed_base64'],
    'whitespace' => ["MAMC\nAQE=", 'malformed_base64'],
    'missing padding' => ['MAMCAQE', 'malformed_base64'],
    'non-zero padding bits' => ['MAMCAQF=', 'malformed_base64'],
    'not a sequence' => [base64_encode("\x31\x03\x02\x01\x01"), 'not_a_der_sequence'],
    'trailing bytes' => [base64_encode("\x30\x03\x02\x01\x01\x00"), 'not_a_der_sequence'],
    'truncated' => [base64_encode("\x30\x05\x02\x01\x01"), 'not_a_der_sequence'],
    'indefinite length' => [base64_encode("\x30\x80\x02\x01\x01\x00\x00"), 'not_a_der_sequence'],
    'non-minimal length' => [base64_encode("\x30\x81\x03\x02\x01\x01"), 'not_a_der_sequence'],
    'leading zero length' => [base64_encode("\x30\x82\x00\x03\x02\x01\x01"), 'not_a_der_sequence'],
    'too short' => [base64_encode("\x30\x00"), 'not_a_der_sequence'],
    'too long' => [base64_encode("\x30\x82\x30\x01".str_repeat("\x00", 12289)), 'not_a_der_sequence'],
]);

it('limits and checks a certificate chain', function (): void {
    $der = base64_encode("\x30\x03\x02\x01\x01");
    expect(CertificateInspector::chain([]))->toBe([])->and(CertificateInspector::chain([$der, $der]))->toHaveCount(2);
    expect(fn () => CertificateInspector::chain(array_fill(0, 11, $der)))->toThrow(CertificateRefused::class);
    expect(fn () => CertificateInspector::chain([$der, 'x']))->toThrow(CertificateRefused::class);
    expect(fn () => CertificateInspector::chain(['k' => $der]))->toThrow(CertificateRefused::class);
    expect(CertificateInspector::fingerprint("\x30\x03\x02\x01\x01"))->toBe(hash('sha256', "\x30\x03\x02\x01\x01"));
});
