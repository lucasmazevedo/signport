<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Finalization\CompletionKind;
use App\Domain\Finalization\EngineCallContext;
use App\Domain\Finalization\ValidationState;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineFinalizationAdapter;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use Tests\Support\PythonProcess;
use Tests\Support\TransportFixture;

/** The finalization adapter over the scripted fixture: every answer sorted by what the Hub may do next. */
const FA_PREPARATION = '01936f3c-0000-7000-8000-0000000000aa';
const FA_ATTEMPT = '01936f3c-0000-7000-8000-0000000000bb';
const FA_VALIDATION = '01936f3c-0000-7000-8000-0000000000cc';
const FA_KEY = 'fin-01936f3c0000700080000000000000';
const FA_COMPLETE = '/v1/pdf/preparations/'.FA_PREPARATION.'/complete';
const FA_REPORT = '/v1/pdf/validations/'.FA_VALIDATION;
const FA_POLICY = 'icpbr-pades-rb';

function faSha(): string
{
    return hash('sha256', 'signed');
}

function faCert(): string
{
    return hash('sha256', 'cert');
}

function faSignature(): string
{
    return str_repeat("\x5a", 256);
}

function faAdapter(string $mode = 'testing'): EngineFinalizationAdapter
{
    config(['signport.operating_mode' => $mode]);
    $settings = new EngineSettings(TransportFixture::get()->url(), 'synthetic-token-0123456789abcdefghijklmnop', Mode::Testing);
    $client = new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings, static fn (float $seconds) => null);

    return new EngineFinalizationAdapter($client, app(OperatingMode::class));
}

function faBound(string $mode = 'testing', float $window = 30.0, float $lease = 120.0): EngineFinalizationAdapter
{
    return faAdapter($mode)->within(new EngineCallContext($window, $lease, FA_POLICY, faCert()));
}

function faScript(string $method, string $path, array $responses): TransportFixture
{
    $fixture = TransportFixture::fresh();
    $fixture->script($method, $path, $responses);

    return $fixture;
}

function faError(int $status, string $code): array
{
    return ['status' => $status, 'body' => json_encode(['code' => $code, 'message' => 'refused', 'correlation_id' => '{{correlation_id}}', 'retryable' => false])];
}

function faCompleted(): array
{
    return ['status' => 200, 'body' => json_encode(['preparation_id' => FA_PREPARATION, 'attempt_id' => FA_ATTEMPT, 'status' => 'completed',
        'artifact' => ['artifact_ref' => 'artifacts/'.FA_PREPARATION.'/'.faSha().'.bin', 'sha256' => faSha(), 'size_bytes' => 4096]])];
}

function faEntry(array $checks = [], string $decision = 'valid', ?string $certificate = null, string $field = 'Sig1'): array
{
    $all = [];
    foreach (['integrity', 'coverage', 'chain', 'validity_period', 'revocation', 'key_usage', 'policy', 'timestamp', 'modifications'] as $name) {
        $all[$name] = ['status' => $name === 'timestamp' ? 'not_applicable' : 'passed'];
    }

    return ['field_name' => $field, 'signer_certificate_sha256' => $certificate ?? faCert(), 'decision' => $decision, 'checks' => [...$all, ...$checks]];
}

function faReport(array $override = [], ?array $signatures = null, array $drop = []): array
{
    $report = [...[
        'validation_id' => FA_VALIDATION, 'status' => 'completed', 'artifact_sha256' => faSha(), 'policy' => FA_POLICY, 'decision' => 'valid',
        'signatures' => $signatures ?? [faEntry()], 'trust_bundle_version' => 'synthetic-1', 'checked_at' => '2029-12-31T23:00:00Z',
    ], ...$override];

    return ['status' => 200, 'body' => json_encode(array_diff_key($report, array_flip($drop)))];
}

function faComplete(EngineFinalizationAdapter $adapter)
{
    return $adapter->complete(FA_PREPARATION, FA_ATTEMPT, faSignature(), faCert(), FA_KEY);
}

function faStart(EngineFinalizationAdapter $adapter, string $policy = FA_POLICY, ?string $certificate = null)
{
    return $adapter->startValidation('artifacts/'.FA_PREPARATION.'/'.faSha().'.bin', faSha(), $policy, $certificate ?? faCert(), FA_KEY);
}

it('sends nothing without a call context or without time left', function (): void {
    $fixture = TransportFixture::fresh();
    $unbound = faAdapter();
    expect(faComplete($unbound)->kind)->toBe(CompletionKind::Misconfigured)
        ->and(faStart($unbound)->later)->toBeTrue()
        ->and($unbound->readValidation(FA_VALIDATION, faSha())->state)->toBe(ValidationState::Later);
    foreach ([faBound(window: 0.0), faBound(lease: (float) EngineCallContext::LEASE_MARGIN_SECONDS)] as $spent) {
        expect(faComplete($spent)->kind)->toBe(CompletionKind::Later)
            ->and(faStart($spent)->later)->toBeTrue()
            ->and($spent->readValidation(FA_VALIDATION, faSha())->state)->toBe(ValidationState::Later);
    }
    expect($fixture->log())->toBe([]);
});

it('bounds the budget by the window and by the lease less its margin', function (): void {
    expect((new EngineCallContext(500.0, 120.0))->budgetSeconds())->toBe(110.0)
        ->and((new EngineCallContext(20.0, 120.0))->budgetSeconds())->toBe(20.0)
        ->and((new EngineCallContext(20.0, 5.0))->budgetSeconds())->toBe(0.0);
});

it('sorts every completion answer and sends it exactly once', function (array $answer, CompletionKind $kind): void {
    $fixture = faScript('POST', FA_COMPLETE, [$answer, faCompleted()]);

    $result = faComplete(faBound());

    expect($result->kind)->toBe($kind)->and($fixture->log())->toHaveCount(1)
        ->and(print_r($result, true))->not->toContain(substr(base64_encode(faSignature()), 0, 32));
})->with([
    'completed' => [faCompleted(), CompletionKind::Completed],
    'credentials' => [faError(401, 'UNAUTHENTICATED'), CompletionKind::Misconfigured],
    'forbidden' => [faError(403, 'FORBIDDEN'), CompletionKind::Misconfigured],
    'gone' => [faError(404, 'NOT_FOUND'), CompletionKind::Contradiction],
    'another signature' => [faError(409, 'CONFLICT'), CompletionKind::Contradiction],
    'idempotency conflict' => [faError(409, 'IDEMPOTENCY_CONFLICT'), CompletionKind::Contradiction],
    'expired' => [faError(410, 'PREPARATION_EXPIRED'), CompletionKind::Refused],
    'too large' => [faError(413, 'PAYLOAD_TOO_LARGE'), CompletionKind::Refused],
    'bad signature' => [faError(422, 'SIGNATURE_INVALID'), CompletionKind::Refused],
    'rate limited' => [faError(429, 'RATE_LIMITED'), CompletionKind::Later],
    'busy' => [faError(503, 'SERVICE_UNAVAILABLE'), CompletionKind::Later],
    'fault' => [faError(500, 'INTERNAL_ERROR'), CompletionKind::Unknown],
    'undeclared' => [['status' => 202, 'body' => '{}'], CompletionKind::Unknown],
    'invalid' => [['status' => 200, 'body' => '{}'], CompletionKind::Unknown],
    'reset' => [['reset' => true], CompletionKind::Unknown],
]);

it('waits without counting when the Engine is not there', function (): void {
    config(['signport.operating_mode' => 'testing']);
    // Nothing listens there: the request is never sent.
    $port = PythonProcess::freePort();
    $settings = new EngineSettings("http://127.0.0.1:$port", 'synthetic-token-0123456789abcdefghijklmnop', Mode::Testing);
    $client = new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings, static fn (float $seconds) => null);
    $adapter = (new EngineFinalizationAdapter($client, app(OperatingMode::class)))->within(new EngineCallContext(30.0, 120.0, FA_POLICY, faCert()));

    expect(faComplete($adapter)->kind)->toBe(CompletionKind::Later);
});

it('asks a validation once with both expectations', function (array $answer, bool $accepted, bool $refused, bool $later): void {
    $fixture = faScript('POST', '/v1/pdf/validations', [$answer]);

    $started = faStart(faBound());

    expect([$started->accepted, $started->refused, $started->later])->toBe([$accepted, $refused, $later])
        ->and($fixture->log())->toHaveCount(1)->and($fixture->log()[0]['body'])->toContain('expected_certificate_sha256', 'expected_policy');
})->with([
    'accepted' => [['status' => 202, 'body' => json_encode(['validation_id' => FA_VALIDATION, 'status' => 'pending'])], true, false, false],
    'other bytes' => [faError(422, 'DOCUMENT_HASH_MISMATCH'), false, true, false],
    'bad reference' => [faError(422, 'STORAGE_REF_INVALID'), false, true, false],
    'another 422' => [faError(422, 'UNSUPPORTED_POLICY'), false, false, false],
    'credentials' => [faError(401, 'UNAUTHENTICATED'), false, false, true],
    'busy' => [faError(503, 'SERVICE_UNAVAILABLE'), false, false, true],
    'conflict' => [faError(409, 'IDEMPOTENCY_CONFLICT'), false, false, false],
    'fault' => [faError(500, 'INTERNAL_ERROR'), false, false, false],
    'reset' => [['reset' => true], false, false, false],
]);

it('refuses to ask a validation without both expectations or with others than bound', function (): void {
    $fixture = TransportFixture::fresh();
    $adapter = faBound();

    expect(faStart($adapter, '')->refused)->toBeTrue()
        ->and(faStart($adapter, FA_POLICY, '')->refused)->toBeTrue()
        ->and(faStart($adapter, FA_POLICY, faSha())->refused)->toBeTrue()
        ->and(faStart(faAdapter()->within(new EngineCallContext(30.0, 120.0)))->refused)->toBeTrue()
        ->and($fixture->log())->toBe([]);
});

it('reads a valid report bound to the digest, the policy and one signer', function (): void {
    faScript('GET', FA_REPORT, [faReport()]);

    $read = faBound()->readValidation(FA_VALIDATION, faSha());

    expect([$read->state, $read->decision, $read->signatureValid, $read->certificateBound, $read->policyPassed])
        ->toBe([ValidationState::Completed, 'valid', true, true, true])
        ->and($read->artifactSha256)->toBe(faSha())->and($read->trustBundleVersion)->toBe('synthetic-1');
});

it('never reads a valid decision from a report that does not answer the expectations', function (array $answer): void {
    faScript('GET', FA_REPORT, [$answer]);

    expect(faBound()->readValidation(FA_VALIDATION, faSha())->state)->toBe(ValidationState::Unknown);
})->with([
    'other bytes' => [faReport(['artifact_sha256' => str_repeat('0', 64)])],
    'no policy' => [faReport(drop: ['policy'])],
    'another signer' => [faReport(signatures: [faEntry(certificate: str_repeat('1', 64))])],
    'the signer twice' => [faReport(signatures: [faEntry(), faEntry(field: 'Sig2')])],
    'policy not evaluated' => [faReport(signatures: [faEntry(['policy' => ['status' => 'not_applicable']])])],
    'not found' => [faError(404, 'NOT_FOUND')],
    'fault' => [faError(500, 'INTERNAL_ERROR')],
    'reset' => [['reset' => true]],
]);

it('asks nothing about a report when the expectations are missing', function (): void {
    $fixture = TransportFixture::fresh();
    $adapter = faAdapter()->within(new EngineCallContext(30.0, 120.0));

    expect($adapter->readValidation(FA_VALIDATION, faSha())->state)->toBe(ValidationState::Unknown)->and($fixture->log())->toBe([]);
});

it('keeps pending, failed, outage and invalid apart', function (array $answer, ValidationState $state): void {
    // The client retries safe GETs twice on 429/503. Script the entire outage.
    $calls = in_array($answer['status'] ?? null, [429, 503], true) ? 3 : 1;
    $fixture = faScript('GET', FA_REPORT, array_fill(0, $calls, $answer));

    expect(faBound()->readValidation(FA_VALIDATION, faSha())->state)->toBe($state)
        ->and($fixture->log())->toHaveCount($calls);
})->with([
    'pending' => [faReport(['status' => 'pending', 'decision' => null, 'checked_at' => null, 'signatures' => []]), ValidationState::Running],
    'failed' => [faReport(['status' => 'failed', 'decision' => null, 'checked_at' => null, 'signatures' => []]), ValidationState::Failed],
    'credentials' => [faError(401, 'UNAUTHENTICATED'), ValidationState::Later],
    'busy' => [faError(503, 'SERVICE_UNAVAILABLE'), ValidationState::Later],
    'rate limited' => [faError(429, 'RATE_LIMITED'), ValidationState::Later],
    'invalid' => [faReport(['decision' => 'invalid'], [faEntry(['integrity' => ['status' => 'failed', 'code' => 'DIGEST_MISMATCH']], 'invalid')]), ValidationState::Completed],
]);

it('accepts a laboratory trust bundle only in development and testing', function (string $mode, ValidationState $state): void {
    faScript('GET', FA_REPORT, [faReport(['trust_bundle_version' => 'lab-2026.12'])]);

    expect(faBound($mode)->readValidation(FA_VALIDATION, faSha())->state)->toBe($state);
})->with([
    'testing' => ['testing', ValidationState::Completed],
    'development' => ['development', ValidationState::Completed],
    'prealpha' => ['prealpha', ValidationState::Unknown],
    'production' => ['production', ValidationState::Unknown],
]);
