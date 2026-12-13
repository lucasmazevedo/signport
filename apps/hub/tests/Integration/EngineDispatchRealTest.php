<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\Documents\Documents;
use App\Domain\DomainRefused;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\DeleteEnd;
use App\Domain\Engine\StartAttempt;
use App\Domain\Installation\Mode;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Reconciliation\Reconciler;
use App\Domain\Signatures\SigningWorkflow;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use App\Infrastructure\Engine\MonotonicDeadline;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\DB;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\RealEngine;

/**
 * A4b against the real Engine: the production application under uvicorn (development test profile, loopback, synthetic PDF
 * and PKI of the Engine's own tests). Engine settings used and assumed by the Hub: operation deadline 90 s, idempotency lease 100 s
 * (the Engine requires lease >= deadline + 10 s and deadline > its validation timeout), idempotency retention 86400 s, preparation TTL ceiling 3600 s. Nothing is mocked.
 * The acceptance profile (SIGNPORT_DIFF_SCALE=10) repeats the lease scenario with the Engine's own defaults (AC-20): lease 300 s,
 * operation deadline 120 s, retention 86400 s. Both processes read the same host clock; the Hub decides horizons by the database
 * clock and its own deadlines by the monotonic clock, which the scenario drives.
 */
beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->storage = sys_get_temp_dir().'/signport-real-'.bin2hex(random_bytes(6));
    mkdir($this->storage, 0750, true);
    realEngines(true);
});

afterEach(function (): void {
    foreach (realEngines() as $engine) {
        $engine->stop();
    }
    realEngines(true);
    $this->hub->destroy();
    exec('rm -rf '.escapeshellarg($this->storage));
});

/** @return list<RealEngine> every Engine this test started, so that each is stopped */
function realEngines(bool $reset = false, ?RealEngine $add = null): array
{
    static $engines = [];
    if ($reset) {
        $engines = [];
    }
    if ($add !== null) {
        $engines[] = $add;
    }

    return $engines;
}

/** @param array<string, string> $options */
function realStartEngine(array $options = []): RealEngine
{
    $options = ['--sample-pdf' => test()->storage.'/sample.pdf', '--operation-deadline' => '90', '--lease' => '100', ...$options];
    $engine = new RealEngine(test()->storage, $options);
    realEngines(add: $engine);
    test()->engineOptions = $options;
    Dispatch::point($engine->url(), $engine->token(), 600, (int) $options['--operation-deadline']);

    return $engine;
}

/** The Engine reads the original from its own storage at the reference the Hub stored: put the same bytes there. */
function realAttempt(RealEngine $engine): array
{
    $domain = test()->a;
    $pdf = (string) file_get_contents(test()->storage.'/sample.pdf');
    $version = app(Documents::class)->addVersion($domain->actor(), $domain->document, $pdf);
    mkdir(test()->storage.'/originals/'.$domain->tenant, 0750, true);
    copy(test()->storage.'/sample.pdf', test()->storage.'/'.$version->storageRef);
    $request = $domain->request($version->id);
    $attempt = app(StartAttempt::class)->start($domain->actor(), $request, $engine->signerDerBase64(), $engine->chainDerBase64(), Hub::ORIGIN);

    return [$attempt, $version->storageRef];
}

function realClientFor(RealEngine $engine): EngineClient
{
    $settings = new EngineSettings($engine->url(), $engine->token(), Mode::Testing);

    return new EngineClient(new EngineTransport($settings), app(SchemaValidator::class), $settings);
}

it('starts, creates and binds a real preparation, and the Engine agrees with what the Hub stored', function (): void {
    $engine = realStartEngine();
    [$attempt] = realAttempt($engine);

    $end = Dispatch::dispatcher()->create($this->a->tenant, $attempt);

    expect($end)->toBe(CreateEnd::Bound)->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent');
    $row = DB::selectOne('SELECT * FROM engine_preparations WHERE attempt_id = ?', [$attempt]);
    $get = realClientFor($engine)->getPreparation($row->preparation_id, new MonotonicDeadline(20));
    expect($get->succeeded())->toBeTrue()->and($get->value->status)->toBe('prepared')
        ->and($get->value->signedAttributesDigestBase64)->toBe($row->signed_attributes_digest_b64)
        ->and($get->value->byteRangeDigestBase64)->toBe($row->byte_range_digest_b64)
        ->and($get->value->certificateSha256)->toBe($row->certificate_sha256);
});

it('recovers a lost 201 with the same key: the Engine replays the same preparation', function (): void {
    $engine = realStartEngine();
    [$attempt] = realAttempt($engine);
    // The worker dies after the Engine answered and before the Hub recorded anything (real SIGKILL).
    $child = $this->hub->child(['ENGINE_BASE_URL' => $engine->url(), 'ENGINE_SERVICE_TOKEN' => $engine->token()],
        base_path('tests/Support/engine-child.php'), 'create', $this->a->tenant, $attempt, 'kill', 'engine.after_send');
    expect($child->wait())->toBe(137)->and(Dispatch::dispatches($attempt))->toBe(['1 create pending'])
        ->and(Dispatch::requestState($attempt))->toBe('reserved');
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create created']);
    // One preparation exists, under the one key: its id is the bound one.
    $id = DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id');
    expect(realClientFor($engine)->getPreparation($id, new MonotonicDeadline(20))->succeeded())->toBeTrue();
});

function realLeaseTakeover(int $lease, int $deadline): void
{
    $engine = realStartEngine(['--crash-at' => 'after_prepared_blob', '--lease' => (string) $lease, '--operation-deadline' => (string) $deadline]);
    [$attempt] = realAttempt($engine);
    $step = 0;
    $now = 0;
    $clock = function () use (&$now): int {
        return $now;
    };
    $sleeper = function (float $seconds) use (&$step, &$now, $engine, $lease): void {
        $step++;
        if ($step === 1) {
            // The Engine died mid-creation, after reserving the key. Bring the same Engine back, without the fault.
            $options = test()->engineOptions;
            unset($options['--crash-at']);
            realEngines(add: new RealEngine($engine->storage, $options, $engine->state, $engine->port));
        } elseif ($step === 2) {
            sleep($lease + 1); // the lease of the dead reserver runs out: the next retry is a takeover attempt
            $now += ($lease + 1) * 1_000_000_000;
        } else {
            $now += 10_000_000_000_000; // the horizon passes
        }
    };

    $end = Dispatch::dispatcher($sleeper, $clock)->create(test()->a->tenant, $attempt);

    // Send 1 met the crash; send 2 a live lease (503); send 3 the takeover, which this Engine still answers with 503 because
    // the crash left the prepared blob of the reserved id behind until the Engine's own orphan cleanup (E4). The Hub keeps
    // every uncertainty, binds nothing and gives up at the horizon: the attempt expires as engine_outcome_unknown.
    $outcomes = DB::table('engine_dispatches')->where('attempt_id', $attempt)->orderBy('seq')->get();
    expect($end)->toBe(CreateEnd::Expired)->and($outcomes->count())->toBeGreaterThanOrEqual(3)
        ->and($outcomes->pluck('outcome')->unique()->all())->toBe(['unknown'])
        ->and($outcomes[0]->http_status)->toBeNull()
        ->and($outcomes[1]->http_status)->toBe(503)->and($outcomes[1]->error_code)->toBe('SERVICE_UNAVAILABLE')
        ->and($outcomes[2]->http_status)->toBe(503)
        ->and(Dispatch::requestState($attempt))->toBe('unresolved')->and(Dispatch::attemptStatus($attempt))->toBe('expired')
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->toBeNull();
}

it('keeps retrying with one key through a live lease, an Engine restart and a lease takeover, and never makes a second preparation', function (): void {
    realLeaseTakeover(100, 90);
});

it('does the same at the Engine default lease of 300 s and operation deadline of 120 s (AC-20)', function (): void {
    realLeaseTakeover(300, 120);
})->skip(fn (): bool => (int) getenv('SIGNPORT_DIFF_SCALE') < 10, 'acceptance profile: SIGNPORT_DIFF_SCALE=10');

it('records a definitive Engine refusal and fails the attempt', function (): void {
    $engine = realStartEngine();
    [$attempt, $ref] = realAttempt($engine);
    file_put_contents($this->storage.'/'.$ref, "\n%tampered\n", FILE_APPEND);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Refused)
        ->and(Dispatch::attemptStatus($attempt))->toBe('failed')
        ->and(DB::table('engine_dispatches')->where('attempt_id', $attempt)->value('error_code'))->toBe('DOCUMENT_HASH_MISMATCH');
});

it('cancels a bound preparation at the Engine and is idempotent afterwards', function (): void {
    $engine = realStartEngine();
    [$attempt] = realAttempt($engine);
    Dispatch::dispatcher()->create($this->a->tenant, $attempt);
    $id = DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id');

    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);

    expect(Dispatch::dispatcher()->delete($this->a->tenant, $attempt))->toBe(DeleteEnd::Deleted)
        ->and(Dispatch::dispatcher()->delete($this->a->tenant, $attempt))->toBe(DeleteEnd::NotNeeded);
    $get = realClientFor($engine)->getPreparation($id, new MonotonicDeadline(20));
    expect($get->value->status)->toBe('cancelled')->and(Dispatch::attemptStatus($attempt))->toBe('cancelled');
});

it('deletes the preparation of a cancelled attempt whose create is learned late', function (): void {
    $engine = realStartEngine();
    [$attempt] = realAttempt($engine);
    // The worker dies right after the Engine created the preparation; the user cancels before anyone learned its id.
    $child = $this->hub->child(['ENGINE_BASE_URL' => $engine->url(), 'ENGINE_SERVICE_TOKEN' => $engine->token()],
        base_path('tests/Support/engine-child.php'), 'create', $this->a->tenant, $attempt, 'kill', 'engine.after_send');
    expect($child->wait())->toBe(137);
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::CleanupOnly)
        ->and(Dispatch::attemptStatus($attempt))->toBe('cancelled');
    $id = DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id');
    expect(Dispatch::dispatcher()->delete($this->a->tenant, $attempt))->toBe(DeleteEnd::Deleted)
        ->and(realClientFor($engine)->getPreparation($id, new MonotonicDeadline(20))->value->status)->toBe('cancelled');
});

it('issues and replays an authorization bound to what the real Engine prepared', function (): void {
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $engine = realStartEngine();
    [$attempt] = realAttempt($engine);
    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound);
    $consents = app(Consents::class);
    $consents->record($this->a->actor(), $attempt, $consents->preview($this->a->actor(), $attempt)->sha256);

    $issued = app(IssueAuthorization::class)->issue($this->a->user, $attempt, 'synthetic-real-engine-key-1');
    $replayed = app(IssueAuthorization::class)->issue($this->a->user, $attempt, 'synthetic-real-engine-key-1');

    $claims = json_decode((string) base64_decode(strtr(explode('.', json_decode($issued, true)['jws'])[1], '-_', '+/')), true);
    $row = DB::selectOne('SELECT * FROM engine_preparations WHERE attempt_id = ?', [$attempt]);
    expect($replayed)->toBe($issued)
        ->and($claims['preparation_id'])->toBe($row->preparation_id)
        ->and($claims['signed_attributes_digest_b64'])->toBe($row->signed_attributes_digest_b64)
        ->and($claims['certificate_sha256'])->toBe($row->certificate_sha256)
        ->and(DB::table('engine_observations')->where('attempt_id', $attempt)->where('observed_status', 'prepared')->count())->toBeGreaterThanOrEqual(2);
});

/**
 * The simulated signer of the test harness (D-A11): signs the SHA-256 of the signed attributes with the Engine's
 * synthetic laboratory key and completes the preparation. The Hub has no such path (P5).
 */
/** The reference harness, standing in for the P5 result endpoint: it completes only an attempt that is still signing. */
function realComplete(RealEngine $engine, string $attempt): void
{
    $status = Dispatch::attemptStatus($attempt);
    if ($status !== 'signing') {
        throw new LogicException("the harness refuses to complete an attempt that is $status");
    }
    realForceComplete($engine, $attempt, 200);
}

/** Signs and asks the Engine to complete, whatever the Hub says. */
function realForceComplete(RealEngine $engine, string $attempt, int $expected): void
{
    $row = DB::selectOne('SELECT p.preparation_id, p.signed_attributes_digest_b64, p.certificate_sha256 FROM engine_preparations p WHERE p.attempt_id = ?', [$attempt]);
    $key = json_decode((string) file_get_contents($engine->state.'/instance.json'), true)['signer_key_pem'];
    $digestInfo = hex2bin('3031300d060960864801650304020105000420').base64_decode($row->signed_attributes_digest_b64);
    expect(openssl_private_encrypt($digestInfo, $signature, $key, OPENSSL_PKCS1_PADDING))->toBeTrue();

    $response = (new Factory)->withToken($engine->token())
        ->withHeaders(['Idempotency-Key' => 'harness-'.str_replace('-', '', $attempt)])
        ->post($engine->url()."/v1/pdf/preparations/{$row->preparation_id}/complete", [
            'attempt_id' => $attempt, 'signature_b64' => base64_encode($signature),
            'signature_algorithm' => 'RSA_PKCS1_V1_5', 'certificate_sha256' => $row->certificate_sha256,
        ]);
    expect($response->status())->toBe($expected, $response->body());
    expect($response->json($expected === 200 ? 'status' : 'code'))->toBe($expected === 200 ? 'completed' : 'SERVICE_UNAVAILABLE');
}

/** Reserved by StartAttempt, then prepared, consented, issued and consumed, with passes of the reconciler as the only worker. */
function realConsumedAttempt(): string
{
    [$attempt] = realAttempt(realEngines()[0]);
    app(Reconciler::class)->run();
    $consents = app(Consents::class);
    $consents->record(test()->a->actor(), $attempt, $consents->preview(test()->a->actor(), $attempt)->sha256);
    $issued = json_decode(app(IssueAuthorization::class)->issue(test()->a->user, $attempt, null), true);
    $claims = json_decode((string) base64_decode(strtr(explode('.', $issued['jws'])[1], '-_', '+/')), true);
    app(ConsumeAuthorization::class)->consume(new ConsumeRequest($issued['jws'], $claims['attempt_id'], $claims['certificate_sha256'],
        $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8));

    return $attempt;
}

/** Copies a whole Engine state directory, as an operator's snapshot of its volume would. */
function realCopy(string $from, string $to): void
{
    exec('rm -rf '.escapeshellarg($to).' && cp -Rp '.escapeshellarg($from).' '.escapeshellarg($to), result_code: $code);
    expect($code)->toBe(0);
}

it('carries one attempt from reservation to the completed Engine signature, surviving an Engine outage', function (): void {
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $engine = realStartEngine();
    [$attempt] = realAttempt($engine);
    $engine->stop();

    expect(app(Reconciler::class)->run())->toMatchArray(['creates' => 1, 'failed' => 0])
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown']);
    realEngines(add: $engine = new RealEngine($engine->storage, test()->engineOptions, $engine->state, $engine->port));
    expect(app(Reconciler::class)->run())->toMatchArray(['creates' => 1, 'observations' => 1, 'failed' => 0, 'open_incidents' => 0])
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent');

    $consents = app(Consents::class);
    $consents->record($this->a->actor(), $attempt, $consents->preview($this->a->actor(), $attempt)->sha256);
    $issued = json_decode(app(IssueAuthorization::class)->issue($this->a->user, $attempt, null), true);
    $claims = json_decode((string) base64_decode(strtr(explode('.', $issued['jws'])[1], '-_', '+/')), true);
    $consumed = json_decode(app(ConsumeAuthorization::class)->consume(new ConsumeRequest($issued['jws'], $claims['attempt_id'],
        $claims['certificate_sha256'], $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8)), true);
    expect($consumed['status'])->toBe('consumed');
    realComplete($engine, $attempt);

    expect(app(Reconciler::class)->run())->toMatchArray(['observations' => 1, 'failed' => 0, 'open_incidents' => 0, 'held' => 0])
        ->and(Dispatch::attemptStatus($attempt))->toBe('signing')
        ->and(DB::table('engine_observations')->where('attempt_id', $attempt)->where('observed_status', 'completed')->count())->toBe(1);
});

it('detects a real Engine rolled back behind what the Hub observed, and gates the installation', function (): void {
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $engine = realStartEngine();
    $attempt = realConsumedAttempt();
    // A coordinated snapshot of the Engine while the preparation is still `prepared`: its own checks accept it later.
    $engine->stop();
    realCopy($engine->state, $engine->storage.'-state');
    realCopy($engine->storage, $engine->storage.'-storage');
    realEngines(add: $engine = new RealEngine($engine->storage, test()->engineOptions, $engine->state, $engine->port));
    realComplete($engine, $attempt);
    app(Reconciler::class)->run();

    $engine->stop();
    realCopy($engine->storage.'-state', $engine->state);
    realCopy($engine->storage.'-storage', $engine->storage);
    realEngines(add: new RealEngine($engine->storage, test()->engineOptions, $engine->state, $engine->port));
    $report = app(Reconciler::class)->run();

    expect($report)->toMatchArray(['failed' => 0])->and($report['open_incidents'])->toBeGreaterThanOrEqual(1)
        ->and(DB::table('engine_integrity_incidents')->where('kind', 'state_regression')->where('scope', 'global')->count())->toBe(1)
        ->and(app(Reconciler::class)->run())->toMatchArray(['held' => 1, 'observations' => 0])
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required')
        ->and(fn () => app(StartAttempt::class)->start($this->a->actor(), $this->a->request(),
            realEngines()[0]->signerDerBase64(), realEngines()[0]->chainDerBase64(), Hub::ORIGIN))->toThrow(DomainRefused::class, 'integrity incident');
    exec('rm -rf '.escapeshellarg($engine->storage.'-state').' '.escapeshellarg($engine->storage.'-storage'));
});

it('refuses to complete a cancelled attempt, in the harness and then at the Engine (AC-21)', function (): void {
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $engine = realStartEngine();
    $attempt = realConsumedAttempt();
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);

    expect(fn () => realComplete($engine, $attempt))->toThrow(LogicException::class, 'cancelled');

    // Once the wanted cancellation reaches the Engine, even a caller that ignores the Hub gets no signature. Engine
    // v0.1.0 answers a keyed completion of a terminal preparation with a retryable 503 (its E9 key reservation), not
    // 409: a P5 result flow must bound its retries and read the preparation.
    expect(app(Reconciler::class)->run())->toMatchArray(['deletes' => 1, 'failed' => 0]);
    realForceComplete($engine, $attempt, 503);
    $id = DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id');
    expect(realClientFor($engine)->getPreparation($id, new MonotonicDeadline(20))->value->status)->toBe('cancelled');
});
