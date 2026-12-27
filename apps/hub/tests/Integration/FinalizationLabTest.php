<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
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
use App\Domain\Signatures\LaboratorySelection;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\ResultAdmission;
use App\Domain\Signatures\SentRequests;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\HandleInertiaRequests;
use App\Infrastructure\Cryptography\Jws\SelectionJwsVerifier;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineFinalizationAdapter;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Storage\SignedArtifactStorage;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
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
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    [$this->hub] = Hub::withActiveKey();
    config()->set('signport.development_notice', true);
    FlabBrowser::$cookies = [];
    FlabBrowser::$csrf = null;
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

/** The cookies and CSRF token of one browser, kept by this file alone so that it runs without any other test file. */
final class FlabBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

/** One request through the HTTP kernel, with every middleware of the App and no listener. */
function flabHttp(string $method, string $path, array $server = [], array $form = []): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $headers = ['HTTP_ACCEPT' => 'application/json'];
    if (FlabBrowser::$csrf !== null) {
        $headers['HTTP_X_XSRF_TOKEN'] = FlabBrowser::$csrf;
    }
    $response = test()->call($method, Hub::ORIGIN.$path, $form, FlabBrowser::$cookies, [], [...$headers, ...$server]);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            FlabBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            FlabBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

/** @return array<string, string> */
function flabInertia(): array
{
    return ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? ''];
}

function flabSignIn(string $email): void
{
    FlabBrowser::$cookies = [];
    FlabBrowser::$csrf = null;
    flabHttp('GET', '/entrar', flabInertia());
    expect(flabHttp('POST', '/entrar', ['HTTP_X_INERTIA' => 'true'], ['email' => $email, 'password' => Invited::PASSWORD])->getStatusCode())->toBeIn([200, 303]);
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

/**
 * The journey up to an admitted signature, with the real adapter bound.
 *
 * @return array<string, mixed>
 */
function flabAdmitted(): array
{
    // The application itself stays inert: only this test binds the adapter.
    expect(app(FinalizationEngine::class))->toBeInstanceOf(UnconfiguredFinalizationEngine::class);
    $calls = new ArrayObject;
    app()->instance(FinalizationEngine::class, flabRecording(new EngineFinalizationAdapter(app(EngineClient::class), app(OperatingMode::class)), $calls));

    $people = Invited::people();
    $original = (string) file_get_contents(test()->storage.'/sample.pdf');
    $document = app(DocumentIntake::class)->createDocument($people->owner, Streams::of($original), 'Laboratorio.pdf');
    $ref = (string) DB::table('document_versions')->where('id', $document->version->id)->value('storage_ref');
    mkdir(dirname(test()->storage.'/'.$ref), 0700, true);
    file_put_contents(test()->storage.'/'.$ref, $original);

    $request = app(SentRequests::class)->invite($people->owner, $document->documentId, 1, 'bia@example.test', Purpose::DocumentSignature, 1);
    app(HostedInvitation::class)->claim($people->bia, $request, hash('sha256', $people->link($request)));
    $signer = new Actor($people->owner->tenantId, $people->bia);

    config()->set('signport.console_origin', 'https://console.example.test');
    $selection = app(LaboratorySelection::class);
    $compact = $selection->issue($people->bia, $request);
    $key = $selection->publicKey();
    $verified = app(SelectionJwsVerifier::class)->verify($compact, static fn (string $kid) => $kid === $key->kid ? $key : null);
    expect($verified->claims->transactionId)->toBe($request)
        ->and($verified->claims->documentVersionId)->toBe($document->version->id)
        ->and($verified->activeAt(time()))->toBeTrue();
    $leaf = test()->engine->signerDerBase64();
    $chain = test()->engine->chainDerBase64();
    $start = fn (string $der, string $origin = Hub::ORIGIN) => app(StartAttempt::class)->start($signer, $request, $der, $chain, $origin);
    expect(fn () => $start($leaf))->toThrow(DomainRefused::class, 'the selection does not authorize this certificate');
    $selection->receive($people->bia, $request, $verified->claims->jti, $leaf, $chain);
    $bound = DB::table('selection_receipts')->where('jti', $verified->claims->jti)->value('certificate_sha256');
    expect($bound)->toBe(hash('sha256', (string) base64_decode($leaf, true)))
        ->and(fn () => $start(test()->engine->otherSignerDerBase64()))->toThrow(DomainRefused::class, 'the selection does not authorize this certificate')
        ->and(fn () => $start($leaf, 'https://console.example.test'))->toThrow(DomainRefused::class, 'the selection does not authorize this certificate')
        ->and(DB::table('signing_attempts')->where('signing_request_id', $request)->count())->toBe(0);

    $attempt = app(StartAttempt::class)->start($signer, $request, test()->engine->signerDerBase64(), test()->engine->chainDerBase64(), Hub::ORIGIN);
    expect(Dispatch::dispatcher()->create($signer->tenantId, $attempt))->toBe(CreateEnd::Bound);
    $consents = app(Consents::class);
    $consents->record($signer, $attempt, $consents->preview($signer, $attempt)->sha256);
    $issued = json_decode(app(IssueAuthorization::class)->issue($signer->userId, $attempt, null), true, 512, JSON_THROW_ON_ERROR);
    $claims = json_decode((string) base64_decode(strtr(explode('.', $issued['jws'])[1], '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR);
    app(ConsumeAuthorization::class)->consume(new ConsumeRequest($issued['jws'], $attempt, $claims['certificate_sha256'],
        $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8));

    $preparation = DB::table('engine_preparations')->where('attempt_id', $attempt)->first();
    $key = json_decode((string) file_get_contents(test()->engine->state.'/instance.json'), true, 512, JSON_THROW_ON_ERROR)['signer_key_pem'];
    // RSASSA-PKCS1-v1_5 over the digest the Engine returned (DigestInfo of SHA-256), never a second hash of it.
    $digestInfo = hex2bin('3031300d060960864801650304020105000420').base64_decode($preparation->signed_attributes_digest_b64);
    expect(openssl_private_encrypt($digestInfo, $signature, $key, OPENSSL_PKCS1_PADDING))->toBeTrue()
        ->and(app(ResultAdmission::class)->admit($signer, $attempt, $signature))->toBeTrue();

    return compact('attempt', 'bound', 'calls', 'document', 'original', 'people', 'preparation', 'request', 'signature', 'signer');
}

it('carries a synthetic document from invitation to a published artifact that the real laboratory Engine validated', function (): void {
    ['attempt' => $attempt, 'bound' => $bound, 'calls' => $calls, 'document' => $document, 'original' => $original, 'people' => $people, 'preparation' => $preparation, 'request' => $request, 'signature' => $signature, 'signer' => $signer] = flabAdmitted();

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
        ->and($report->expected_certificate_sha256)->toBe($bound)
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

    // The same publication as the App gives it to the invited signer, after a real sign-in.
    $downloads = static fn () => DB::table('audit_events')->where('event_type', 'signature.downloaded');
    expect($downloads()->count())->toBe(0);
    flabSignIn('bia@example.test');
    $base = "/assinaturas/$request";

    $page = flabHttp('GET', "$base/resultado", flabInertia());
    expect($page->getStatusCode())->toBe(200);
    $result = $page->json('props.result');
    $utc = static fn (string $at): string => (new DateTimeImmutable($at))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
    expect($result)->toMatchArray([
        'id' => $request, 'documentId' => $document->documentId, 'name' => 'Laboratorio.pdf', 'version' => 1, 'party' => 'signer',
        'state' => 'signed', 'moving' => false, 'environment' => 'sandbox', 'signedAvailable' => true,
        'signedSize' => strlen($signed), 'publishedAt' => $utc($artifact->published_at),
    ]);
    $codes = DB::selectOne('SELECT array_to_json(reason_codes)::text AS codes FROM validation_reports WHERE id = ?', [$report->id])->codes;
    expect($result['validation'])->toMatchArray([
        'decision' => 'valid', 'executionStatus' => 'completed', 'validatedAt' => $utc($report->validated_at),
        'signatureValid' => true, 'certificateBound' => true, 'policyPassed' => true,
        'reasonCodes' => json_decode($codes, true, 512, JSON_THROW_ON_ERROR),
    ])->and($result['validation']['dimensions'])->toEqual($dimensions)
        ->and(array_column($result['timeline'], 'kind'))->toContain('signature_result_received', 'signature_completed', 'signature_validated', 'signature_published');

    $state = flabHttp('GET', "$base/resultado/estado");
    expect($state->getStatusCode())->toBe(200)
        ->and($state->json())->toBe(['state' => 'signed', 'moving' => false, 'signedAvailable' => true])
        ->and((string) $state->headers->get('Cache-Control'))->toContain('no-store')
        ->and($downloads()->count())->toBe(0);

    foreach (['?preview=1', ''] as $query) {
        $response = flabHttp('GET', "$base/assinado$query");
        expect($response->getStatusCode())->toBe(200);
        $bytes = (string) $response->getContent();
        // Compared as booleans and digests: a failure never prints the document.
        expect($bytes === $signed)->toBeTrue()
            ->and(hash('sha256', $bytes))->toBe($artifact->sha256)
            ->and($response->headers->get('Content-Type'))->toBe('application/pdf')
            ->and($response->headers->get('Content-Length'))->toBe((string) strlen($signed))
            ->and((string) $response->headers->get('Content-Disposition'))->toContain('attachment')->toContain('Laboratorio-assinado-v1.pdf')
            ->and($response->headers->get('X-Content-Type-Options'))->toBe('nosniff')
            ->and((string) $response->headers->get('Cache-Control'))->toContain('no-store')->toContain('private')
            ->and($response->headers->get('Cross-Origin-Resource-Policy'))->toBe('same-origin')
            ->and($response->headers->get('Referrer-Policy'))->toBe('no-referrer');
    }

    $events = $downloads()->get();
    expect($events)->toHaveCount(2)
        ->and($events->pluck('target_id')->unique()->values()->all())->toBe([$attempt])
        ->and($events->pluck('actor_type')->unique()->values()->all())->toBe(['user'])
        ->and($events->pluck('actor_id')->unique()->values()->all())->toBe([$people->bia])
        ->and($events->pluck('tenant_id')->unique()->values()->all())->toBe([$signer->tenantId])
        ->and($events->map(static fn (object $event): string => json_decode($event->details, true)['kind'])->unique()->values()->all())->toBe(['signer'])
        ->and($events->map(static fn (object $event): string => json_decode($event->details, true)['phase'])->sort()->values()->all())->toBe(['download', 'preview']);

    // A third real account of the fixture learns nothing, and leaves no event.
    app(AccountService::class)->createVerified('Caio Teste', 'caio@example.test', Invited::PASSWORD);
    flabSignIn('caio@example.test');
    $audited = DB::table('audit_events')->count();
    $missing = '01a29649-0000-7000-8000-000000000000';
    foreach (['resultado', 'resultado/estado', 'assinado', 'assinado?preview=1'] as $path) {
        $real = flabHttp('GET', "$base/$path");
        $none = flabHttp('GET', "/assinaturas/$missing/$path");
        $body = (string) $real->getContent();
        expect($real->getStatusCode())->toBe(404)->and($none->getStatusCode())->toBe(404)
            ->and(str_replace($request, 'X', $body) === str_replace($missing, 'X', (string) $none->getContent()))->toBeTrue()
            ->and(str_contains($body, '%PDF-'))->toBeFalse()
            ->and(str_contains($body, 'Laboratorio'))->toBeFalse()
            ->and(str_contains($body, $artifact->sha256))->toBeFalse()
            ->and(str_contains($body, $document->documentId))->toBeFalse();
    }
    expect(DB::table('audit_events')->count())->toBe($audited)->and($downloads()->count())->toBe(2);

    // Reading over HTTP asked the Engine nothing and changed nothing of the signature.
    expect($calls->getArrayCopy())->toBe($asked)->and(flabSnapshot($attempt, $request))->toBe($before);
});

it('publishes once when the Engine goes away and comes back during finalization', function (string $when): void {
    ['attempt' => $attempt, 'request' => $request, 'calls' => $calls] = flabAdmitted();
    // The clock is not waited for: each pass is made due, so that many passes fit in the outage.
    $due = static fn () => DB::update('UPDATE signing_finalizations SET next_run_at = clock_timestamp(), lease_until = NULL WHERE attempt_id = ?', [$attempt]);
    $row = static fn () => DB::table('signing_finalizations')->where('attempt_id', $attempt)->first();
    $completed = static fn (): int => count(array_keys($calls->getArrayCopy(), 'complete:Completed', true));
    if ($when === 'after the completion') {
        app(Finalizer::class)->runOne($attempt);
        expect($completed())->toBe(1);
    }

    $this->engine->kill();
    // More passes than the bounded retries: none of them may count, or the signature would be held.
    for ($pass = 0; $pass < 20; $pass++) {
        $due();
        app(Finalizer::class)->runOne($attempt);
    }
    expect($row()->state)->toBe($when === 'after the completion' ? 'validating' : 'admitted')
        ->and($row()->attempts)->toBe(0)->and($row()->failure_code)->toBeNull();

    $this->engine = $this->engine->restart(true);
    $limit = time() + 120;
    do {
        $due();
        app(Finalizer::class)->runOne($attempt);
        if (in_array($row()->state, ['published', 'failed', 'held'], true)) {
            break;
        }
        usleep(250_000);
    } while (time() < $limit);

    expect([$row()->state, $row()->failure_code])->toBe(['published', null])
        ->and($completed())->toBe(1)
        ->and(DB::table('signed_artifacts')->where('attempt_id', $attempt)->count())->toBe(1)
        ->and(DB::table('signing_usage')->where('request_id', $request)->pluck('state')->all())->toBe(['captured'])
        ->and(DB::table('outbox_events')->where('kind', 'signature.signed')->count())->toBe(1);
})->with(['before the completion', 'after the completion']);
