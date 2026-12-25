<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\Documents\DocumentIntake;
use App\Domain\DomainRefused;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\StartAttempt;
use App\Domain\Finalization\CompletionResult;
use App\Domain\Finalization\ContextualFinalizationEngine;
use App\Domain\Finalization\EngineCallContext;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\Finalizer;
use App\Domain\Finalization\UnconfiguredFinalizationEngine;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\Installation\OperatingMode;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\ResultAdmission;
use App\Domain\Signatures\SentRequests;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineFinalizationAdapter;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Storage\SignedArtifactStorage;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\DB;
use Tests\Support\Dispatch;
use Tests\Support\Hub;
use Tests\Support\Invited;
use Tests\Support\RealEngine;
use Tests\Support\Streams;

/**
 * The finalization journey with the real Hub services and the real Engine under the synthetic laboratory profile. The
 * adapter is bound by this test only; the application keeps its inert Engine. The only signer is the Engine's synthetic
 * laboratory key. A `valid` here means valid under the synthetic laboratory PKI, nothing about ICP-Brasil or legality.
 */
beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->storage = realpath(sys_get_temp_dir()).'/signport-flab-'.bin2hex(random_bytes(6));
    mkdir($this->storage, 0700);
    $this->engine = new RealEngine($this->storage, ['--sample-pdf' => $this->storage.'/sample.pdf', '--lab-profile' => 'lab-synthetic',
        '--operation-deadline' => '90', '--lease' => '100']);
    Dispatch::point($this->engine->url(), $this->engine->token(), 600, 90);
    config()->set('signport.engine_artifact_dir', $this->storage);
});

afterEach(function (): void {
    if (isset($this->engine)) {
        $this->engine->stop();
        (new Filesystem)->deleteDirectory($this->engine->state);
    }
    (new Filesystem)->deleteDirectory($this->storage);
    $this->hub->destroy();
});

/** The real adapter, noting which operation was asked and how it ended; it keeps no argument. */
function flabRecording(FinalizationEngine $inner, ArrayObject $calls): ContextualFinalizationEngine
{
    return new class($inner, $calls) implements ContextualFinalizationEngine
    {
        public function __construct(private FinalizationEngine $inner, private ArrayObject $calls) {}

        public function within(EngineCallContext $context): FinalizationEngine
        {
            if (! $this->inner instanceof ContextualFinalizationEngine) {
                throw new LogicException('already bound to a call');
            }

            return new self($this->inner->within($context), $this->calls);
        }

        public function complete(string $preparationId, string $attemptId, #[SensitiveParameter] string $signature, string $certificateSha256, string $key): CompletionResult
        {
            $result = $this->inner->complete($preparationId, $attemptId, $signature, $certificateSha256, $key);
            $this->calls->append('complete:'.$result->kind->name);

            return $result;
        }

        public function startValidation(string $artifactRef, string $sha256, string $policy, string $certificateSha256, string $key): ValidationStart
        {
            $this->calls->append('start');

            return $this->inner->startValidation($artifactRef, $sha256, $policy, $certificateSha256, $key);
        }

        public function readValidation(string $validationId, string $sha256): ValidationRead
        {
            $result = $this->inner->readValidation($validationId, $sha256);
            $this->calls->append('read:'.$result->state->name);

            return $result;
        }
    };
}

/** @return array<string, mixed> everything a second run must leave as it is */
function flabSnapshot(string $attempt, string $request): array
{
    $rows = static fn (string $table, string $column, string $value): array => DB::table($table)->where($column, $value)->get()->map(static fn (object $row): array => (array) $row)->all();

    return [
        'attempt' => $rows('signing_attempts', 'id', $attempt),
        'finalization' => $rows('signing_finalizations', 'attempt_id', $attempt),
        'artifact' => $rows('signed_artifacts', 'attempt_id', $attempt),
        'reports' => $rows('validation_reports', 'attempt_id', $attempt),
        'usage' => $rows('signing_usage', 'request_id', $request),
        'outbox' => DB::table('outbox_events')->orderBy('id')->get()->map(static fn (object $row): array => (array) $row)->all(),
    ];
}

it('carries a synthetic document from invitation to a published artifact that the real laboratory Engine validated', function (): void {
    // The application itself stays inert: only this test binds the adapter.
    expect(app(FinalizationEngine::class))->toBeInstanceOf(UnconfiguredFinalizationEngine::class);
    $calls = new ArrayObject;
    app()->instance(FinalizationEngine::class, flabRecording(new EngineFinalizationAdapter(app(EngineClient::class), app(OperatingMode::class)), $calls));

    $people = Invited::people();
    $original = (string) file_get_contents($this->storage.'/sample.pdf');
    $document = app(DocumentIntake::class)->createDocument($people->owner, Streams::of($original), 'Laboratorio.pdf');
    $ref = (string) DB::table('document_versions')->where('id', $document->version->id)->value('storage_ref');
    mkdir(dirname($this->storage.'/'.$ref), 0700, true);
    file_put_contents($this->storage.'/'.$ref, $original);

    $request = app(SentRequests::class)->invite($people->owner, $document->documentId, 1, 'bia@example.test', Purpose::DocumentSignature, 1);
    app(HostedInvitation::class)->claim($people->bia, $request, hash('sha256', $people->link($request)));
    $signer = new Actor($people->owner->tenantId, $people->bia);

    $attempt = app(StartAttempt::class)->start($signer, $request, $this->engine->signerDerBase64(), $this->engine->chainDerBase64(), Hub::ORIGIN);
    expect(Dispatch::dispatcher()->create($signer->tenantId, $attempt))->toBe(CreateEnd::Bound);
    $consents = app(Consents::class);
    $consents->record($signer, $attempt, $consents->preview($signer, $attempt)->sha256);
    $issued = json_decode(app(IssueAuthorization::class)->issue($signer->userId, $attempt, null), true, 512, JSON_THROW_ON_ERROR);
    $claims = json_decode((string) base64_decode(strtr(explode('.', $issued['jws'])[1], '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR);
    app(ConsumeAuthorization::class)->consume(new ConsumeRequest($issued['jws'], $attempt, $claims['certificate_sha256'],
        $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8));

    $preparation = DB::table('engine_preparations')->where('attempt_id', $attempt)->first();
    $key = json_decode((string) file_get_contents($this->engine->state.'/instance.json'), true, 512, JSON_THROW_ON_ERROR)['signer_key_pem'];
    // RSASSA-PKCS1-v1_5 over the digest the Engine returned (DigestInfo of SHA-256), never a second hash of it.
    $digestInfo = hex2bin('3031300d060960864801650304020105000420').base64_decode($preparation->signed_attributes_digest_b64);
    expect(openssl_private_encrypt($digestInfo, $signature, $key, OPENSSL_PKCS1_PADDING))->toBeTrue()
        ->and(app(ResultAdmission::class)->admit($signer, $attempt, $signature))->toBeTrue();

    // Nothing moves a due time by hand: the worker waits as it would.
    $limit = time() + 180;
    do {
        app(Finalizer::class)->runOne($attempt);
        $finalization = DB::table('signing_finalizations')->where('attempt_id', $attempt)->first();
        if (in_array($finalization->state, ['published', 'failed', 'held'], true)) {
            break;
        }
        usleep(250_000);
    } while (time() < $limit);

    $report = DB::table('validation_reports')->where('attempt_id', $attempt)->orderByDesc('round')->first();
    $seen = json_encode(['calls' => $calls->getArrayCopy(), 'decision' => $report?->decision, 'dimensions' => $report?->dimensions, 'reasons' => $report?->reason_codes]);
    expect([$finalization->state, $finalization->failure_code])->toBe(['published', null], (string) $seen);

    $artifact = DB::table('signed_artifacts')->where('attempt_id', $attempt)->first();
    $exported = (string) file_get_contents($this->storage.'/'.$finalization->artifact_ref);
    $signed = app(SignedArtifactStorage::class)->read($artifact->storage_ref, $artifact->sha256, (int) $artifact->size_bytes);
    expect($finalization->artifact_ref)->toBe('artifacts/'.$preparation->preparation_id.'/'.$artifact->sha256.'.bin')
        ->and($signed === $exported)->toBeTrue()
        ->and(hash('sha256', $signed))->toBe($artifact->sha256)->and($artifact->sha256)->toBe($finalization->artifact_sha256)
        ->and(strlen($signed))->toBe((int) $finalization->artifact_size)
        ->and($signed !== $original)->toBeTrue()->and(str_starts_with($signed, $original))->toBeTrue()
        ->and($artifact->published_at)->not->toBeNull()->and($artifact->validation_report_id)->toBe($report->id);

    expect($report->execution_status)->toBe('completed')->and($report->decision)->toBe('valid')
        ->and($report->artifact_sha256)->toBe($artifact->sha256)
        ->and($report->trust_bundle_version)->toStartWith('lab-')
        ->and($report->expected_policy)->toBe('icpbr-pades-rb')
        ->and($report->expected_certificate_sha256)->toBe(hash('sha256', (string) base64_decode($this->engine->signerDerBase64(), true)))
        ->and(DB::table('validation_requests')->where('attempt_id', $attempt)->count())->toBe(1);
    $dimensions = json_decode($report->dimensions, true, 512, JSON_THROW_ON_ERROR);
    foreach (['integrity', 'coverage', 'chain', 'validity_period', 'revocation', 'key_usage', 'policy', 'modifications'] as $dimension) {
        expect($dimensions[$dimension] ?? null)->toBe('passed', $dimension);
    }

    $asked = $calls->getArrayCopy();
    expect(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('signed')
        ->and(DB::table('signing_requests')->where('id', $request)->value('status'))->toBe('closed')
        ->and(DB::table('signing_usage')->where('request_id', $request)->pluck('state')->all())->toBe(['captured'])
        ->and(DB::table('outbox_events')->where('kind', 'signature.signed')->count())->toBe(1)
        ->and(DB::table('outbox_events')->where('kind', 'signature.failed')->count())->toBe(0)
        ->and(DB::table('signing_results')->where('attempt_id', $attempt)->value('signature_enc'))->toBeNull()
        ->and(array_slice($asked, 0, 2))->toBe(['complete:Completed', 'start'])
        ->and(array_count_values($asked)['start'])->toBe(1)
        ->and($asked[array_key_last($asked)])->toBe('read:Completed');

    $before = flabSnapshot($attempt, $request);
    expect(app(Finalizer::class)->runOne($attempt))->toBeFalse()
        ->and(fn () => app(ResultAdmission::class)->admit($signer, $attempt, $signature))->toThrow(DomainRefused::class)
        ->and(flabSnapshot($attempt, $request))->toBe($before)
        ->and($calls->getArrayCopy())->toBe($asked)
        ->and(app(SignedArtifactStorage::class)->read($artifact->storage_ref, $artifact->sha256, (int) $artifact->size_bytes) === $signed)->toBeTrue();
});
