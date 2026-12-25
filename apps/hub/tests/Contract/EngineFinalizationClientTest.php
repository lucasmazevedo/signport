<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\Mode;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Engine\Dto\CompletedPreparation;
use App\Infrastructure\Engine\Dto\CompletePreparationRequest;
use App\Infrastructure\Engine\Dto\CreateValidationRequest;
use App\Infrastructure\Engine\Dto\ValidationAccepted;
use App\Infrastructure\Engine\Dto\ValidationReport;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Engine\ReplyKind;
use App\Infrastructure\Engine\TransportFailure;
use App\Infrastructure\Engine\TransportFailureKind;
use Tests\Support\TransportFixture;

/**
 * MVP-5 preparation: completion and validation of the typed client over the scripted fixture (the declared contract and
 * its violations). The real Engine is exercised in EngineFinalizationContractTest.
 */
const FC_PREPARATION = '01936f3c-0000-7000-8000-0000000000aa';
const FC_ATTEMPT = '01936f3c-0000-7000-8000-0000000000bb';
const FC_VALIDATION = '01936f3c-0000-7000-8000-0000000000cc';
const FC_KEY = 'cmp-01936f3c0000700080000000000000';
const FC_COMPLETE = '/v1/pdf/preparations/'.FC_PREPARATION.'/complete';
const FC_REPORT = '/v1/pdf/validations/'.FC_VALIDATION;

function fcClient(float $createTimeout = 130.0, int $maxBytes = EngineSettings::MAX_RESPONSE_BYTES): EngineClient
{
    $settings = new EngineSettings(TransportFixture::get()->url(), 'synthetic-token-0123456789abcdefghijklmnop', Mode::Testing,
        maxResponseBytes: $maxBytes, createTimeout: $createTimeout);

    return new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings, static fn (float $seconds) => null);
}

function fcDeadline(): MonotonicDeadline
{
    return new MonotonicDeadline(30.0);
}

function fcRequest(?string $signature = null): CompletePreparationRequest
{
    return new CompletePreparationRequest(FC_ATTEMPT, $signature ?? base64_encode(str_repeat("\x5a", 256)), 'RSA_PKCS1_V1_5', hash('sha256', 'cert'));
}

function fcSha(): string
{
    return hash('sha256', 'signed');
}

function fcCompleted(array $override = [], array $artifact = []): string
{
    return json_encode([...[
        'preparation_id' => FC_PREPARATION, 'attempt_id' => FC_ATTEMPT, 'status' => 'completed',
        'artifact' => [...['artifact_ref' => 'artifacts/'.FC_PREPARATION.'/'.fcSha().'.bin', 'sha256' => fcSha(), 'size_bytes' => 4096], ...$artifact],
    ], ...$override]);
}

function fcChecks(array $override = []): array
{
    $checks = [];
    foreach (['integrity', 'coverage', 'chain', 'validity_period', 'revocation', 'key_usage', 'policy', 'timestamp', 'modifications'] as $name) {
        $checks[$name] = ['status' => $name === 'timestamp' ? 'not_applicable' : 'passed'];
    }

    return [...$checks, ...$override];
}

function fcReport(array $override = [], ?array $checks = null, string $signature = 'valid'): string
{
    return json_encode([...[
        'validation_id' => FC_VALIDATION, 'status' => 'completed', 'artifact_sha256' => fcSha(), 'policy' => 'icpbr-pades-rb', 'decision' => 'valid',
        'signatures' => [['field_name' => 'Sig1', 'signer_certificate_sha256' => hash('sha256', 'cert'), 'decision' => $signature, 'checks' => $checks ?? fcChecks()]],
        'trust_bundle_version' => 'synthetic-1', 'checked_at' => '2029-12-31T23:00:00Z',
    ], ...$override]);
}

function fcError(string $code): string
{
    return json_encode(['code' => $code, 'message' => 'refused', 'correlation_id' => '{{correlation_id}}', 'retryable' => false]);
}

function fcScript(string $method, string $path, array $responses): TransportFixture
{
    $fixture = TransportFixture::fresh();
    $fixture->script($method, $path, $responses);

    return $fixture;
}

it('completes a preparation with the canonical bytes and the stable key', function (): void {
    $fixture = fcScript('POST', FC_COMPLETE, [['status' => 200, 'body' => fcCompleted()]]);

    $reply = fcClient()->completePreparation(FC_PREPARATION, fcRequest(), FC_KEY, fcDeadline());

    expect($reply->kind)->toBe(ReplyKind::Success)->and($reply->value)->toBeInstanceOf(CompletedPreparation::class)
        ->and($reply->value->artifactSha256)->toBe(fcSha())->and($reply->value->sizeBytes)->toBe(4096)
        ->and($reply->value->artifactRef)->toBe('artifacts/'.FC_PREPARATION.'/'.fcSha().'.bin');
    $log = $fixture->log();
    expect($log)->toHaveCount(1)->and($log[0]['body'])->toBe(fcRequest()->canonicalJson())
        ->and($log[0]['headers']['idempotency-key'])->toBe([FC_KEY])
        ->and($log[0]['headers']['authorization'])->toBe(['Bearer synthetic-token-0123456789abcdefghijklmnop']);
});

it('never accepts an answer about something else, a malformed one or an incomplete one', function (array $answer, ReplyKind $kind): void {
    fcScript('POST', FC_COMPLETE, [$answer]);

    $reply = fcClient()->completePreparation(FC_PREPARATION, fcRequest(), FC_KEY, fcDeadline());

    expect($reply->kind)->toBe($kind)->and($reply->value)->toBeNull();
})->with([
    'another preparation' => [['status' => 200, 'body' => fcCompleted(['preparation_id' => FC_ATTEMPT])], ReplyKind::Invalid],
    'another attempt' => [['status' => 200, 'body' => fcCompleted(['attempt_id' => FC_PREPARATION])], ReplyKind::Invalid],
    'an artifact of another preparation' => [['status' => 200, 'body' => fcCompleted(artifact: ['artifact_ref' => 'artifacts/'.FC_ATTEMPT.'/'.fcSha().'.bin'])], ReplyKind::Invalid],
    'an artifact named for other bytes' => [['status' => 200, 'body' => fcCompleted(artifact: ['artifact_ref' => 'artifacts/'.FC_PREPARATION.'/'.str_repeat('0', 64).'.bin'])], ReplyKind::Invalid],
    'an original as artifact' => [['status' => 200, 'body' => fcCompleted(artifact: ['artifact_ref' => 'originals/a/b.pdf'])], ReplyKind::Invalid],
    'a traversal' => [['status' => 200, 'body' => fcCompleted(artifact: ['artifact_ref' => '../etc/passwd'])], ReplyKind::Invalid],
    'an empty artifact' => [['status' => 200, 'body' => fcCompleted(artifact: ['size_bytes' => 0])], ReplyKind::Invalid],
    'no artifact' => [['status' => 200, 'body' => '{"preparation_id":"'.FC_PREPARATION.'","attempt_id":"'.FC_ATTEMPT.'","status":"completed"}'], ReplyKind::Invalid],
    'another status' => [['status' => 200, 'body' => fcCompleted(['status' => 'completing'])], ReplyKind::Invalid],
    'an extra member' => [['status' => 200, 'body' => fcCompleted(['published' => true])], ReplyKind::Invalid],
    'a duplicate member' => [['status' => 200, 'body' => substr(fcCompleted(), 0, -1).',"status":"completed"}'], ReplyKind::Invalid],
    'not JSON' => [['status' => 200, 'body' => '<html>'], ReplyKind::Invalid],
    'another media type' => [['status' => 200, 'body' => fcCompleted(), 'headers' => ['Content-Type' => 'text/plain']], ReplyKind::Invalid],
    'an undeclared 202' => [['status' => 202, 'body' => fcCompleted()], ReplyKind::Undeclared],
    'a redirect' => [['status' => 307, 'headers' => ['Location' => '/x']], ReplyKind::Undeclared],
    'authentication' => [['status' => 401, 'body' => fcError('UNAUTHENTICATED')], ReplyKind::Rejected],
    'unknown preparation' => [['status' => 404, 'body' => fcError('NOT_FOUND')], ReplyKind::Rejected],
    'idempotency conflict' => [['status' => 409, 'body' => fcError('IDEMPOTENCY_CONFLICT')], ReplyKind::Rejected],
    'another signature' => [['status' => 409, 'body' => fcError('CONFLICT')], ReplyKind::Rejected],
    'expired' => [['status' => 410, 'body' => fcError('PREPARATION_EXPIRED')], ReplyKind::Rejected],
    'a bad signature' => [['status' => 422, 'body' => fcError('SIGNATURE_INVALID')], ReplyKind::Rejected],
    'busy' => [['status' => 503, 'body' => fcError('SERVICE_UNAVAILABLE')], ReplyKind::Rejected],
]);

it('sends a completion or a validation once, whatever happens to it', function (array $first): void {
    foreach ([[FC_COMPLETE, fn () => fcClient(0.5)->completePreparation(FC_PREPARATION, fcRequest(), FC_KEY, fcDeadline())],
        ['/v1/pdf/validations', fn () => fcClient(0.5)->createValidation(new CreateValidationRequest('a/b.pdf', fcSha()), FC_KEY, fcDeadline())]] as [$path, $call]) {
        $fixture = fcScript('POST', $path, [$first, ['status' => 200, 'body' => fcCompleted()]]);
        try {
            expect($call()->succeeded())->toBeFalse();
        } catch (TransportFailure $failure) {
            // The request may have reached the Engine: nothing here says it did not.
            expect($failure->kind)->not->toBe(TransportFailureKind::BudgetExhausted);
        }
        expect($fixture->log())->toHaveCount(1);
    }
})->with([
    'busy' => [['status' => 503, 'body' => '{}']],
    'rate limited' => [['status' => 429, 'headers' => ['Retry-After' => '1'], 'body' => '{}']],
    'reset' => [['reset' => true]],
    'timeout' => [['status' => 200, 'body' => '{}', 'delay_head' => 2]],
    'truncated' => [['status' => 200, 'body' => '{"preparation_id":"x"}', 'truncate_after' => 5]],
]);

it('bounds the size of an answer', function (): void {
    fcScript('POST', FC_COMPLETE, [['status' => 200, 'body' => fcCompleted()]]);
    expect(fn () => fcClient(maxBytes: 100)->completePreparation(FC_PREPARATION, fcRequest(), FC_KEY, fcDeadline()))
        ->toThrow(fn (TransportFailure $f) => $f->kind === TransportFailureKind::SizeExceeded);
});

it('refuses a request that breaks the contract before sending anything', function (): void {
    $fixture = TransportFixture::fresh();
    $client = fcClient();
    foreach ([
        fn () => $client->completePreparation('../x', fcRequest(), FC_KEY, fcDeadline()),
        fn () => $client->completePreparation(FC_PREPARATION, fcRequest(), 'short', fcDeadline()),
        fn () => $client->completePreparation(FC_PREPARATION, fcRequest('not base64!'), FC_KEY, fcDeadline()),
        fn () => $client->createValidation(new CreateValidationRequest('../x', fcSha()), FC_KEY, fcDeadline()),
        fn () => $client->createValidation(new CreateValidationRequest('a/b.pdf', 'xyz'), FC_KEY, fcDeadline()),
        fn () => $client->createValidation(new CreateValidationRequest('a/b.pdf', fcSha()), 'short', fcDeadline()),
        fn () => $client->getValidation('../x', fcSha(), fcDeadline()),
    ] as $call) {
        expect($call)->toThrow(InvalidArgumentException::class);
    }
    expect($fixture->log())->toBe([]);
});

it('never shows or serializes the raw signature', function (): void {
    $signature = base64_encode(str_repeat("\x5a", 256));
    $request = fcRequest($signature);

    ob_start();
    var_dump($request);
    $dumps = ob_get_clean().print_r($request, true).json_encode($request);
    expect($dumps)->not->toContain(substr($signature, 0, 32))->and(fn () => serialize($request))->toThrow(LogicException::class);
});

it('keeps the raw signature out of exception traces', function (): void {
    $before = ini_set('zend.exception_ignore_args', '0');
    $signature = base64_encode(str_repeat("\x5a", 256));
    fcScript('POST', FC_COMPLETE, [['reset' => true]]);
    try {
        fcClient()->completePreparation(FC_PREPARATION, fcRequest($signature), FC_KEY, fcDeadline());
        $this->fail('expected a transport failure');
    } catch (TransportFailure $failure) {
        for ($e = $failure; $e !== null; $e = $e->getPrevious()) {
            $strings = [];
            $trace = $e->getTrace();
            array_walk_recursive($trace, static function (mixed $value) use (&$strings): void {
                if (is_string($value)) {
                    $strings[] = $value;
                }
            });
            expect(implode("\n", $strings))->not->toContain(substr($signature, 0, 32));
        }
    } finally {
        ini_set('zend.exception_ignore_args', (string) $before);
    }
});

it('submits a validation and omits the expectations that were not given', function (): void {
    $accepted = json_encode(['validation_id' => FC_VALIDATION, 'status' => 'pending']);
    $fixture = fcScript('POST', '/v1/pdf/validations', [['status' => 202, 'body' => $accepted], ['status' => 200, 'body' => $accepted], ['status' => 409, 'body' => fcError('IDEMPOTENCY_CONFLICT')]]);
    $request = new CreateValidationRequest('a/b.pdf', fcSha());

    $reply = fcClient()->createValidation($request, FC_KEY, fcDeadline());

    expect($reply->value)->toBeInstanceOf(ValidationAccepted::class)->and($reply->value->validationId)->toBe(FC_VALIDATION)
        ->and($fixture->log()[0]['body'])->toBe('{"artifact_ref":"a/b.pdf","expected_sha256":"'.fcSha().'"}')
        ->and((new CreateValidationRequest('a/b.pdf', fcSha(), 'icpbr-pades-rb', fcSha()))->canonicalJson())->toContain('expected_certificate_sha256', 'expected_policy')
        // Only 202 accepts, and the contract declares no 409 for this operation.
        ->and(fcClient()->createValidation($request, FC_KEY, fcDeadline())->kind)->toBe(ReplyKind::Undeclared)
        ->and(fcClient()->createValidation($request, FC_KEY, fcDeadline())->kind)->toBe(ReplyKind::Undeclared);
});

it('keeps valid, invalid, indeterminate, pending and failed apart', function (string $body, string $status, ?string $decision): void {
    fcScript('GET', FC_REPORT, [['status' => 200, 'body' => $body]]);

    $report = fcClient()->getValidation(FC_VALIDATION, fcSha(), fcDeadline())->value;

    expect($report)->toBeInstanceOf(ValidationReport::class)->and($report->status)->toBe($status)->and($report->decision)->toBe($decision);
})->with([
    'valid' => [fcReport(), 'completed', 'valid'],
    'invalid' => [fcReport(['decision' => 'invalid'], fcChecks(['integrity' => ['status' => 'failed', 'code' => 'DIGEST_MISMATCH']]), 'invalid'), 'completed', 'invalid'],
    'indeterminate' => [fcReport(['decision' => 'indeterminate'], fcChecks(['revocation' => ['status' => 'indeterminate', 'code' => 'REVOCATION_SOURCE_UNAVAILABLE']]), 'indeterminate'), 'completed', 'indeterminate'],
    'invalid without signatures' => [fcReport(['decision' => 'invalid', 'signatures' => []]), 'completed', 'invalid'],
    'pending' => [fcReport(['status' => 'pending', 'decision' => null, 'checked_at' => null, 'signatures' => []]), 'pending', null],
    'failed' => [fcReport(['status' => 'failed', 'decision' => null, 'checked_at' => null, 'signatures' => []]), 'failed', null],
]);

it('refuses a report that answers another question or contradicts itself', function (string $body): void {
    fcScript('GET', FC_REPORT, [['status' => 200, 'body' => $body]]);

    $reply = fcClient()->getValidation(FC_VALIDATION, fcSha(), fcDeadline());

    expect($reply->kind)->toBe(ReplyKind::Invalid)->and($reply->value)->toBeNull();
})->with([
    'another validation' => [fcReport(['validation_id' => FC_ATTEMPT])],
    'other bytes' => [fcReport(['artifact_sha256' => str_repeat('0', 64)])],
    'valid while pending' => [fcReport(['status' => 'pending'])],
    'valid while failed' => [fcReport(['status' => 'failed'])],
    'completed without a decision' => [fcReport(['decision' => null])],
    'valid without a signature' => [fcReport(['signatures' => []])],
    'valid over an invalid signature' => [fcReport(signature: 'invalid')],
    'valid over an indeterminate signature' => [fcReport(signature: 'indeterminate')],
    'valid over a failed check' => [fcReport(checks: fcChecks(['chain' => ['status' => 'failed']]))],
    'valid over an indeterminate check' => [fcReport(checks: fcChecks(['revocation' => ['status' => 'indeterminate']]))],
    ...array_combine(
        array_map(static fn (string $d): string => "valid without evaluating $d", ['integrity', 'coverage', 'chain', 'validity_period', 'revocation', 'key_usage', 'modifications']),
        array_map(static fn (string $d): array => [fcReport(checks: fcChecks([$d => ['status' => 'not_applicable']]))],
            ['integrity', 'coverage', 'chain', 'validity_period', 'revocation', 'key_usage', 'modifications']),
    ),
    'a missing dimension' => [fcReport(checks: array_diff_key(fcChecks(), ['revocation' => 1]))],
    'an unknown decision' => [fcReport(['decision' => 'trusted'])],
    'no trust bundle' => [fcReport(['trust_bundle_version' => null])],
]);

it('retries only the report read, on 503 and not on 404 or a timeout', function (): void {
    $busy = ['status' => 503, 'body' => fcError('SERVICE_UNAVAILABLE')];
    $fixture = fcScript('GET', FC_REPORT, [$busy, $busy, ['status' => 200, 'body' => fcReport()]]);
    expect(fcClient()->getValidation(FC_VALIDATION, fcSha(), fcDeadline())->succeeded())->toBeTrue()->and($fixture->log())->toHaveCount(3);

    $fixture = fcScript('GET', FC_REPORT, [['status' => 404, 'body' => fcError('NOT_FOUND')], ['status' => 200, 'body' => fcReport()]]);
    expect(fcClient()->getValidation(FC_VALIDATION, fcSha(), fcDeadline())->kind)->toBe(ReplyKind::Rejected)->and($fixture->log())->toHaveCount(1);
});
