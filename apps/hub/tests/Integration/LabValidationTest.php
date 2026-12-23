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
 * Laboratory profile: the first signed PDF validated `valid` by the real Engine, under the synthetic laboratory PKI
 * and its pinned laboratory revocation evidence. Nothing is mocked: the Engine prepares, completes and validates.
 * This says "valid under the laboratory PKI". It says nothing about ICP-Brasil conformity or legal validity.
 *
 * With SIGNPORT_LAB_EVIDENCE_DIR set, the original, the signed PDF, the report and a hash summary are written there
 * (synthetic content only; no key, token or secret).
 */
function labEngine(): RealEngine
{
    static $engine = null;
    if ($engine === null) {
        $storage = sys_get_temp_dir().'/signport-final-'.bin2hex(random_bytes(6));
        mkdir($storage, 0750, true);
        $engine = new RealEngine($storage, ['--sample-pdf' => $storage.'/sample.pdf', '--lab-profile' => 'lab-synthetic']);
        register_shutdown_function(function () use ($engine, $storage): void {
            $engine->stop();
            exec('rm -rf '.escapeshellarg($storage).' '.escapeshellarg($engine->state));
        });
    }

    return $engine;
}

function labClient(?string $token = null): EngineClient
{
    $engine = labEngine();
    $settings = new EngineSettings($engine->url(), $token ?? $engine->token(), Mode::Testing);

    return new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings);
}

function labDeadline(): MonotonicDeadline
{
    return new MonotonicDeadline(120.0);
}

function labKey(): string
{
    return 'fin-'.str_replace('-', '', (string) Str::uuid7());
}

/** A prepared preparation and the request that completes it with the synthetic signer. @return array{string, CompletePreparationRequest} */
function labPrepared(): array
{
    $engine = labEngine();
    $version = (string) Str::uuid7();
    $ref = 'originals/'.Str::uuid7().'/'.$version.'.pdf';
    mkdir(dirname($engine->storage.'/'.$ref), 0750, true);
    copy($engine->storage.'/sample.pdf', $engine->storage.'/'.$ref);
    $certificate = $engine->signerDerBase64();
    $preparation = labClient()->createPreparation(new CreatePreparationRequest($version, $ref, (string) hash_file('sha256', $engine->storage.'/'.$ref),
        $certificate, $engine->chainDerBase64(), 'icpbr-pades-rb', 'SHA-256', 'RSA_PKCS1_V1_5', gmdate('Y-m-d\TH:i:s\Z', time() + 600)), labKey(), labDeadline())->value;
    $key = json_decode((string) file_get_contents($engine->state.'/instance.json'), true)['signer_key_pem'];
    // RSASSA-PKCS1-v1_5 over the digest the Engine returned (DigestInfo of SHA-256), never a second hash of the document.
    $digestInfo = hex2bin('3031300d060960864801650304020105000420').base64_decode($preparation->signedAttributesDigestBase64);
    expect(openssl_private_encrypt($digestInfo, $signature, $key, OPENSSL_PKCS1_PADDING))->toBeTrue();

    return [$preparation->preparationId, new CompletePreparationRequest((string) Str::uuid7(), base64_encode($signature), 'RSA_PKCS1_V1_5',
        hash('sha256', (string) base64_decode($certificate)))];
}


it('signs a synthetic PDF and the real Engine validates it as valid', function (): void {
    $engine = labEngine();
    [$preparation, $request] = labPrepared();
    $original = (string) file_get_contents($engine->storage.'/sample.pdf');

    $completed = labClient()->completePreparation($preparation, $request, labKey(), labDeadline());
    expect($completed->kind)->toBe(ReplyKind::Success);
    $artifact = $completed->value;
    $path = $engine->storage.'/'.$artifact->artifactRef;
    $signed = (string) file_get_contents($path);
    expect(hash('sha256', $signed))->toBe($artifact->artifactSha256)->and(strlen($signed))->toBe($artifact->sizeBytes)
        ->and($signed)->not->toBe($original)->and(str_starts_with($signed, $original))->toBeTrue();

    $ask = new CreateValidationRequest($artifact->artifactRef, $artifact->artifactSha256, 'icpbr-pades-rb', $request->certificateSha256);
    $accepted = labClient()->createValidation($ask, labKey(), labDeadline());
    expect($accepted->kind)->toBe(ReplyKind::Success);
    $reply = labClient()->getValidation($accepted->value->validationId, $artifact->artifactSha256, labDeadline());
    expect($reply->kind)->toBe(ReplyKind::Success);
    $report = $reply->value;

    expect($report->status)->toBe('completed')->and($report->decision)->toBe('valid')
        ->and($report->artifactSha256)->toBe(hash('sha256', $signed))
        ->and($report->trustBundleVersion)->toStartWith('lab-')
        ->and($report->signatures)->toHaveCount(1)
        ->and($report->signatures[0]->signerCertificateSha256)->toBe($request->certificateSha256)
        ->and($report->signatures[0]->decision)->toBe('valid');
    foreach (['integrity', 'coverage', 'chain', 'validity_period', 'revocation', 'key_usage', 'policy', 'modifications'] as $dimension) {
        expect($report->signatures[0]->checks[$dimension]['status'])->toBe('passed', $dimension);
    }

    if (($dir = getenv('SIGNPORT_LAB_EVIDENCE_DIR')) !== false && $dir !== '') {
        file_put_contents($dir.'/original.pdf', $original);
        file_put_contents($dir.'/signed.pdf', $signed);
        file_put_contents($dir.'/lab-root.pem', "-----BEGIN CERTIFICATE-----\n".chunk_split(labEngine()->chainDerBase64()[1], 64, "\n")."-----END CERTIFICATE-----\n");
        file_put_contents($dir.'/validation-report.json', json_encode([
            'laboratory_profile' => 'lab-synthetic; valid under the synthetic laboratory PKI only, not ICP-Brasil conformity',
            'validation_id' => $report->validationId, 'status' => $report->status, 'decision' => $report->decision,
            'artifact_sha256' => $report->artifactSha256, 'policy' => $report->policy, 'trust_bundle_version' => $report->trustBundleVersion,
            'checked_at' => $report->checkedAt,
            'signatures' => array_map(static fn ($s) => ['field_name' => $s->fieldName, 'signer_certificate_sha256' => $s->signerCertificateSha256,
                'decision' => $s->decision, 'checks' => $s->checks], $report->signatures),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n");
        file_put_contents($dir.'/hashes.json', json_encode(['original_sha256' => hash('sha256', $original), 'signed_sha256' => hash('sha256', $signed),
            'signed_size_bytes' => strlen($signed), 'artifact_ref' => $artifact->artifactRef], JSON_PRETTY_PRINT)."\n");
    }
});

it('never turns an ineligible request or answer into valid', function (): void {
    [$preparation, $request] = labPrepared();
    $artifact = labClient()->completePreparation($preparation, $request, labKey(), labDeadline())->value;
    $read = function (CreateValidationRequest $ask) {
        $accepted = labClient()->createValidation($ask, labKey(), labDeadline());
        expect($accepted->kind)->toBe(ReplyKind::Success);

        return labClient()->getValidation($accepted->value->validationId, $ask->expectedSha256, labDeadline());
    };

    $otherSigner = $read(new CreateValidationRequest($artifact->artifactRef, $artifact->artifactSha256, 'icpbr-pades-rb', str_repeat('0', 64)));
    $withoutExpectations = $read(new CreateValidationRequest($artifact->artifactRef, $artifact->artifactSha256));
    expect($otherSigner->value->decision)->not->toBe('valid')
        // Without expectations the Engine can say valid, which is why publication needs the stored expectations (design 4).
        ->and($withoutExpectations->value->decision)->toBe('valid')
        ->and($withoutExpectations->value->policy)->toBeNull();

    $diverged = labClient()->createValidation(new CreateValidationRequest($artifact->artifactRef, str_repeat('1', 64), 'icpbr-pades-rb', $request->certificateSha256), labKey(), labDeadline());
    $foreign = labClient()->getValidation((string) Str::uuid7(), $artifact->artifactSha256, labDeadline());
    expect($diverged->kind)->toBe(ReplyKind::Rejected)->and($diverged->error->code)->toBe('DOCUMENT_HASH_MISMATCH')
        ->and($foreign->status)->toBe(404);
});
