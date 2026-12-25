<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\Mode;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Engine\Dto\CompletePreparationRequest;
use App\Infrastructure\Engine\Dto\CreatePreparationRequest;
use App\Infrastructure\Engine\Dto\CreateValidationRequest;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Engine\ReplyKind;
use Illuminate\Support\Str;
use Tests\Support\RealEngine;

/**
 * MVP-5 preparation: completion and validation against the real Engine (development test profile, loopback, synthetic
 * PDF, key and normative basis). The raw signature is made here with the synthetic key of the Engine's own tests; no
 * success is mocked.
 */
function finalEngine(): RealEngine
{
    static $engine = null;
    if ($engine === null) {
        $storage = sys_get_temp_dir().'/signport-final-'.bin2hex(random_bytes(6));
        mkdir($storage, 0750, true);
        $engine = new RealEngine($storage, ['--sample-pdf' => $storage.'/sample.pdf']);
        register_shutdown_function(function () use ($engine, $storage): void {
            $engine->stop();
            exec('rm -rf '.escapeshellarg($storage).' '.escapeshellarg($engine->state));
        });
    }

    return $engine;
}

function finalClient(?string $token = null): EngineClient
{
    $engine = finalEngine();
    $settings = new EngineSettings($engine->url(), $token ?? $engine->token(), Mode::Testing);

    return new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings);
}

function finalDeadline(): MonotonicDeadline
{
    return new MonotonicDeadline(120.0);
}

function finalKey(): string
{
    return 'fin-'.str_replace('-', '', (string) Str::uuid7());
}

/** A prepared preparation and the request that completes it with the synthetic signer. @return array{string, CompletePreparationRequest} */
function finalPrepared(): array
{
    $engine = finalEngine();
    $version = (string) Str::uuid7();
    $ref = 'originals/'.Str::uuid7().'/'.$version.'.pdf';
    mkdir(dirname($engine->storage.'/'.$ref), 0750, true);
    copy($engine->storage.'/sample.pdf', $engine->storage.'/'.$ref);
    $certificate = $engine->signerDerBase64();
    $preparation = finalClient()->createPreparation(new CreatePreparationRequest($version, $ref, (string) hash_file('sha256', $engine->storage.'/'.$ref),
        $certificate, $engine->chainDerBase64(), 'icpbr-pades-rb', 'SHA-256', 'RSA_PKCS1_V1_5', gmdate('Y-m-d\TH:i:s\Z', time() + 600)), finalKey(), finalDeadline())->value;
    $key = json_decode((string) file_get_contents($engine->state.'/instance.json'), true)['signer_key_pem'];
    // RSASSA-PKCS1-v1_5 over the digest the Engine returned (DigestInfo of SHA-256), never a second hash of the document.
    $digestInfo = hex2bin('3031300d060960864801650304020105000420').base64_decode($preparation->signedAttributesDigestBase64);
    expect(openssl_private_encrypt($digestInfo, $signature, $key, OPENSSL_PKCS1_PADDING))->toBeTrue();

    return [$preparation->preparationId, new CompletePreparationRequest((string) Str::uuid7(), base64_encode($signature), 'RSA_PKCS1_V1_5',
        hash('sha256', (string) base64_decode($certificate)))];
}

it('completes, replays and refuses a second signature or a reused key', function (): void {
    [$preparation, $request] = finalPrepared();
    $key = finalKey();

    $completed = finalClient()->completePreparation($preparation, $request, $key, finalDeadline());

    expect($completed->kind)->toBe(ReplyKind::Success);
    $artifact = $completed->value;
    $path = finalEngine()->storage.'/'.$artifact->artifactRef;
    expect(hash_file('sha256', $path))->toBe($artifact->artifactSha256)->and(filesize($path))->toBe($artifact->sizeBytes);

    // A lost answer: the same bytes again, with the same key or a new one, give the same artifact.
    expect(finalClient()->completePreparation($preparation, $request, $key, finalDeadline())->value)->toEqual($artifact)
        ->and(finalClient()->completePreparation($preparation, $request, finalKey(), finalDeadline())->value)->toEqual($artifact);

    [, $other] = finalPrepared();
    $sameKey = finalClient()->completePreparation($preparation, $other, $key, finalDeadline());
    $newKey = finalClient()->completePreparation($preparation, $other, finalKey(), finalDeadline());
    expect($sameKey->kind)->toBe(ReplyKind::Rejected)->and($sameKey->status)->toBe(409)->and($sameKey->error->code)->toBe('IDEMPOTENCY_CONFLICT')
        ->and($newKey->kind)->toBe(ReplyKind::Rejected)->and($newKey->status)->toBe(409)->and($newKey->error->code)->toBe('CONFLICT');
});

it('refuses a signature that does not verify, a wrong token and an unknown preparation', function (): void {
    [$preparation, $request] = finalPrepared();
    [, $foreign] = finalPrepared();

    $bad = finalClient()->completePreparation($preparation, $foreign, finalKey(), finalDeadline());
    expect($bad->kind)->toBe(ReplyKind::Rejected)->and($bad->error->code)->toBe('SIGNATURE_INVALID')
        ->and(finalClient(str_repeat('x', 40))->completePreparation($preparation, $request, finalKey(), finalDeadline())->status)->toBe(401)
        ->and(finalClient()->completePreparation((string) Str::uuid7(), $request, finalKey(), finalDeadline())->status)->toBe(404)
        ->and(finalEngine()->errors())->not->toContain(finalEngine()->token());
});

it('validates the artifact and reads the report, distinguishing its decisions', function (): void {
    [$preparation, $request] = finalPrepared();
    $artifact = finalClient()->completePreparation($preparation, $request, finalKey(), finalDeadline())->value;
    $signer = $request->certificateSha256;
    $read = function (CreateValidationRequest $ask) {
        $accepted = finalClient()->createValidation($ask, finalKey(), finalDeadline());
        expect($accepted->kind)->toBe(ReplyKind::Success)->and($accepted->status)->toBe(202);

        return finalClient()->getValidation($accepted->value->validationId, $ask->expectedSha256, finalDeadline());
    };

    $report = $read(new CreateValidationRequest($artifact->artifactRef, $artifact->artifactSha256, 'icpbr-pades-rb', $signer));
    expect($report->kind)->toBe(ReplyKind::Success)->and($report->value->status)->toBe('completed')
        ->and($report->value->signatures)->toHaveCount(1)->and($report->value->signatures[0]->signerCertificateSha256)->toBe($signer);
    // This harness has no revocation source, and the Engine never turns that into "valid": the publication path of
    // MVP-5 gets a real "indeterminate" here. A real "valid" is not reachable through this harness.
    expect($report->value->decision)->toBe('indeterminate')
        ->and($report->value->signatures[0]->checks['integrity']['status'])->toBe('passed')
        ->and($report->value->signatures[0]->checks['revocation'])->toBe(['status' => 'indeterminate', 'code' => 'REVOCATION_SOURCE_UNAVAILABLE']);

    // Another expected signer is a definitive verdict, not an error.
    $other = $read(new CreateValidationRequest($artifact->artifactRef, $artifact->artifactSha256, 'icpbr-pades-rb', str_repeat('0', 64)));
    expect($other->value->decision)->toBe('invalid');

    // A PDF without a signature, under the Hub's own key, is invalid.
    $unsigned = 'originals/'.Str::uuid7().'/'.Str::uuid7().'.pdf';
    mkdir(dirname(finalEngine()->storage.'/'.$unsigned), 0750, true);
    copy(finalEngine()->storage.'/sample.pdf', finalEngine()->storage.'/'.$unsigned);
    $none = $read(new CreateValidationRequest($unsigned, (string) hash_file('sha256', finalEngine()->storage.'/'.$unsigned)));
    expect($none->value->decision)->toBe('invalid')->and($none->value->signatures)->toBe([]);
});

it('keeps the validation idempotency and reports the missing 409 of the contract', function (): void {
    [$preparation, $request] = finalPrepared();
    $artifact = finalClient()->completePreparation($preparation, $request, finalKey(), finalDeadline())->value;
    $ask = new CreateValidationRequest($artifact->artifactRef, $artifact->artifactSha256);
    $key = finalKey();

    $first = finalClient()->createValidation($ask, $key, finalDeadline());
    $replay = finalClient()->createValidation($ask, $key, finalDeadline());
    $conflict = finalClient()->createValidation(new CreateValidationRequest($artifact->artifactRef, str_repeat('0', 64)), $key, finalDeadline());
    $mismatch = finalClient()->createValidation(new CreateValidationRequest($artifact->artifactRef, str_repeat('0', 64)), finalKey(), finalDeadline());

    expect($replay->value->validationId)->toBe($first->value->validationId)
        ->and($conflict->kind)->toBe(ReplyKind::Undeclared)->and($conflict->status)->toBe(409)
        ->and($mismatch->kind)->toBe(ReplyKind::Rejected)->and($mismatch->error->code)->toBe('DOCUMENT_HASH_MISMATCH')
        ->and(finalClient()->getValidation((string) Str::uuid7(), $artifact->artifactSha256, finalDeadline())->status)->toBe(404);
});
