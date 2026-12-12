<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\Mode;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use App\Infrastructure\Engine\Dto\CreatePreparationRequest;
use App\Infrastructure\Engine\Dto\Preparation;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Engine\ReplyKind;
use Illuminate\Support\Str;
use Tests\Support\RealEngine;

/**
 * A4a: the client against the real Engine (development profile, loopback, synthetic PDF and PKI). No success is mocked.
 * Every success and every refusal below is the Engine's own answer, validated by the canonical schemas through Opis.
 */
function realEngine(): RealEngine
{
    static $engine = null;
    if ($engine === null) {
        $storage = sys_get_temp_dir().'/signport-engine-storage-'.bin2hex(random_bytes(6));
        mkdir($storage, 0750, true);
        $engine = new RealEngine($storage, ['--sample-pdf' => $storage.'/sample.pdf']);
        register_shutdown_function(fn () => $engine->stop());
    }

    return $engine;
}

function realClient(?string $token = null): EngineClient
{
    $engine = realEngine();
    $settings = new EngineSettings($engine->url(), $token ?? $engine->token(), Mode::Testing);

    return new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings);
}

function realDeadline(float $seconds = 30.0): MonotonicDeadline
{
    return new MonotonicDeadline($seconds);
}

/** @return array{CreatePreparationRequest, string} the request and the Engine idempotency key */
function realRequest(?string $versionId = null, array $override = []): array
{
    $engine = realEngine();
    $versionId ??= (string) Str::uuid7();
    $tenant = (string) Str::uuid7();
    $ref = 'originals/'.$tenant.'/'.$versionId.'.pdf';
    mkdir($engine->storage.'/originals/'.$tenant, 0750, true);
    copy($engine->storage.'/sample.pdf', $engine->storage.'/'.$ref);
    $sha = hash_file('sha256', $engine->storage.'/'.$ref);

    $request = new CreatePreparationRequest(
        $override['version'] ?? $versionId,
        $override['ref'] ?? $ref,
        $override['sha'] ?? $sha,
        $override['cert'] ?? $engine->signerDerBase64(),
        $override['chain'] ?? $engine->chainDerBase64(),
        'icpbr-pades-rb',
        'SHA-256',
        'RSA_PKCS1_V1_5',
        gmdate('Y-m-d\TH:i:s\Z', time() + 300),
    );

    return [$request, 'att-'.str_replace('-', '', (string) Str::uuid7())];
}

it('reads the Engine capabilities and readiness', function (): void {
    $client = realClient();

    expect($client->readiness(realDeadline())->kind)->toBe(ReplyKind::Success);
    $capabilities = $client->capabilities(realDeadline())->value;
    expect($capabilities->engineVersion)->toBe('0.1.0')
        ->and($capabilities->policies)->toBe(['icpbr-pades-rb'])
        ->and($capabilities->preparationTtlSeconds)->toBeGreaterThanOrEqual(300);
});

it('refuses a wrong service token with the Engine\'s own error', function (): void {
    $reply = realClient(str_repeat('x', 40))->capabilities(realDeadline());

    expect($reply->kind)->toBe(ReplyKind::Rejected)->and($reply->status)->toBe(401)->and($reply->error->code)->toBe('UNAUTHENTICATED');
});

it('inspects a real certificate and binds the facts to its bytes', function (): void {
    $engine = realEngine();
    $inspector = new CertificateInspector(realClient());

    $info = $inspector->inspect($engine->signerDerBase64(), realDeadline());

    expect($info->certificateSha256)->toBe(hash('sha256', base64_decode($engine->signerDerBase64())))
        ->and($info->keyAlgorithm)->toBe('RSA')->and($info->keySizeBits)->toBe(2048)
        ->and($info->keyUsage)->toContain('digitalSignature', 'nonRepudiation')
        ->and($info->subject)->toContain('TITULAR SINTETICO');
    expect(fn () => $inspector->inspect(base64_encode("\x30\x03\x02\x01\x01"), realDeadline()))
        ->toThrow(fn (CertificateRefused $e) => $e->reason === 'engine_rejected');
});

it('creates, replays, reads and cancels a preparation', function (): void {
    $client = realClient();
    [$request, $key] = realRequest();

    $created = $client->createPreparation($request, $key, realDeadline());

    expect($created->kind)->toBe(ReplyKind::Success)->and($created->status)->toBe(201);
    /** @var Preparation $preparation */
    $preparation = $created->value;
    expect($preparation->status)->toBe('prepared')
        ->and($preparation->documentVersionId)->toBe($request->documentVersionId)
        ->and($preparation->documentSha256)->toBe($request->documentSha256)
        ->and($preparation->certificateSha256)->toBe(hash('sha256', base64_decode($request->certificateDerBase64)))
        ->and($preparation->policy)->toBe('icpbr-pades-rb')
        ->and($preparation->digestAlgorithm)->toBe('SHA-256')->and($preparation->signatureAlgorithm)->toBe('RSA_PKCS1_V1_5');

    // The same key and the same body replay the same preparation, with the same declared status (never a 200).
    $replayed = $client->createPreparation($request, $key, realDeadline());
    expect($replayed->kind)->toBe(ReplyKind::Success)->and($replayed->status)->toBe(201)
        ->and($replayed->value->preparationId)->toBe($preparation->preparationId);

    // The same key with another body is a conflict, before any effect.
    $other = new CreatePreparationRequest(...[...(array) (fn () => get_object_vars($request))(), 'expiresAt' => gmdate('Y-m-d\TH:i:s\Z', time() + 200)]);
    $conflict = $client->createPreparation($other, $key, realDeadline());
    expect($conflict->kind)->toBe(ReplyKind::Rejected)->and($conflict->error->code)->toBe('IDEMPOTENCY_CONFLICT')->and($conflict->status)->toBe(409);

    $read = $client->getPreparation($preparation->preparationId, realDeadline());
    expect($read->kind)->toBe(ReplyKind::Success)->and($read->value)->toEqual($preparation);

    $cancelled = $client->cancelPreparation($preparation->preparationId, realDeadline());
    expect($cancelled->kind)->toBe(ReplyKind::Success)->and($cancelled->value->preparationId)->toBe($preparation->preparationId);
    expect($client->cancelPreparation($preparation->preparationId, realDeadline())->kind)->toBe(ReplyKind::Success);
    expect($client->getPreparation($preparation->preparationId, realDeadline())->value->status)->toBe('cancelled');
    // A cancelled preparation is not re-created under its key.
    expect($client->createPreparation($request, $key, realDeadline())->value?->status ?? 'none')->toBeIn(['cancelled', 'none']);

    $unknown = $client->getPreparation((string) Str::uuid7(), realDeadline());
    expect($unknown->kind)->toBe(ReplyKind::Rejected)->and($unknown->error->code)->toBe('NOT_FOUND');
});

it('reports the Engine\'s definitive refusals', function (string $case, string $code): void {
    $client = realClient();
    [$request, $key] = realRequest();
    $engine = realEngine();
    $mutation = match ($case) {
        'hash' => ['sha' => str_repeat('0', 64)],
        'certificate' => ['cert' => base64_encode("\x30\x03\x02\x01\x01")],
        'missing original' => ['ref' => 'originals/'.Str::uuid7().'/'.Str::uuid7().'.pdf'],
    };
    $request = new CreatePreparationRequest(...[...get_object_vars($request), ...array_combine(
        array_map(fn (string $k): string => ['sha' => 'documentSha256', 'cert' => 'certificateDerBase64', 'ref' => 'storageRef'][$k], array_keys($mutation)),
        array_values($mutation),
    )]);

    $reply = $client->createPreparation($request, $key, realDeadline());

    expect($reply->kind)->toBe(ReplyKind::Rejected)->and($reply->error->code)->toBe($code)
        ->and($reply->status)->toBeIn([404, 422, 409]);
    expect($engine->errors())->not->toContain($engine->token());
})->with([
    'wrong digest' => ['hash', 'DOCUMENT_HASH_MISMATCH'],
    'not a certificate' => ['certificate', 'CERTIFICATE_INVALID'],
    'no such original' => ['missing original', 'STORAGE_REF_INVALID'],
]);
