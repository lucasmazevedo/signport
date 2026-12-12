<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\DeleteEnd;
use App\Domain\Engine\EngineTiming;
use App\Domain\Engine\PreparationBinding;
use App\Domain\Engine\StartAttempt;
use App\Domain\Installation\ActionRefused;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Engine\CertificateRefused;
use App\Infrastructure\Engine\Dto\Preparation;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\TransportFixture;

/**
 * A4b: StartAttempt Tx1, the durable dispatch protocol, the outcome table and the binding compare-and-set, against a real
 * PostgreSQL and a scripted Engine (real sockets). The real Engine is exercised in EngineDispatchRealTest.
 */
beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->engine = TransportFixture::fresh();
    Dispatch::point($this->engine->url());
});

afterEach(function (): void {
    $this->hub->destroy();
});

it('writes the attempt and its reservation in one transaction and sends nothing', function (): void {
    [$attempt, $request] = Dispatch::start($this->a, $this->engine);

    $row = DB::selectOne('SELECT a.status, a.state_version, a.certificate_sha256 AS attempt_certificate, a.certificate_label, a.expires_at AS attempt_expires, p.* FROM signing_attempts a '
        .'JOIN engine_preparations p ON p.attempt_id = a.id WHERE a.id = ?', [$attempt]);
    expect($row->status)->toBe('preparing')->and($row->state_version)->toBe(0)
        ->and($row->request_state)->toBe('reserved')
        ->and($row->engine_idempotency_key)->toBe('att-'.str_replace('-', '', $attempt))
        ->and($row->attempt_certificate)->toBe(hash('sha256', "\x30\x03\x02\x01\x01"))
        ->and($row->certificate_label)->toBe('RSA 2048 certificate • issued by unlisted CA • fingerprint '.substr($row->attempt_certificate, 0, 16))
        ->and($row->requested_expires_at)->toBe($row->attempt_expires)
        ->and($row->preparation_id)->toBeNull()
        ->and(DB::selectOne('SELECT (requested_expires_at - first_requested_at = interval \'600 seconds\') AS p, '
            .'(first_requested_at = date_trunc(\'second\', first_requested_at)) AS whole FROM engine_preparations WHERE attempt_id = ?', [$attempt]))
        ->toMatchObject(['p' => true, 'whole' => true]);
    expect(DB::table('engine_dispatches')->count())->toBe(0)
        ->and(Dispatch::creates($this->engine))->toBe([]);
    // The request material is encrypted: neither the DER nor the label is readable in the column.
    $material = (string) DB::selectOne("SELECT convert_from(request_material_enc, 'UTF8') AS m FROM engine_preparations WHERE attempt_id = ?", [$attempt])->m;
    expect($material)->not->toContain(Dispatch::certificate())->and($material)->not->toContain('MAMCAQE');
});

it('refuses to start what it must not', function (string $case): void {
    $other = Domain::tenant('b');
    $request = $this->a->request();
    $this->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer(str_repeat('0', 64))]]);
    $start = function (...$args) use ($case) {
        if ($case === 'another tenant') {
            $this->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
        }

        return app(StartAttempt::class)->start(...$args);
    };
    match ($case) {
        'a certificate that is not the one described' => expect(fn () => $start($this->a->actor(), $request, Dispatch::certificate(), [], Hub::ORIGIN))
            ->toThrow(fn (CertificateRefused $e) => $e->reason === 'fingerprint_mismatch'),
        'another tenant' => expect(fn () => $start($other->actor(), $request, Dispatch::certificate(), [], Hub::ORIGIN))
            ->toThrow(DomainRefused::class),
        'a malformed certificate' => expect(fn () => $start($this->a->actor(), $request, 'not base64!', [], Hub::ORIGIN))
            ->toThrow(CertificateRefused::class),
        'a chain that is too long' => expect(fn () => $start($this->a->actor(), $request, Dispatch::certificate(), array_fill(0, 11, Dispatch::certificate()), Hub::ORIGIN))
            ->toThrow(CertificateRefused::class),
        'an origin that is not https' => expect(fn () => $start($this->a->actor(), $request, Dispatch::certificate(), [], 'http://hub.example.test'))
            ->toThrow(InvalidArgumentException::class),
    };
    expect(DB::table('signing_attempts')->count())->toBe(0)->and(DB::table('engine_preparations')->count())->toBe(0);
})->with(['a certificate that is not the one described', 'another tenant', 'a malformed certificate', 'a chain that is too long', 'an origin that is not https']);

it('refuses a second active attempt, a cancelled request and a request of another signer', function (): void {
    [, $request] = Dispatch::start($this->a, $this->engine);
    $this->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    $start = fn (string $request) => fn () => app(StartAttempt::class)->start($this->a->actor(), $request, Dispatch::certificate(), [], Hub::ORIGIN);

    expect($start($request))->toThrow(fn (DomainRefused $e) => $e->refusal->value === 'conflict');
    app(SigningWorkflow::class)->cancelRequest($this->a->actor(), $request);
    $this->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    expect($start($request))->toThrow(fn (DomainRefused $e) => $e->refusal->value === 'conflict');

    $colleague = Domain::user('colleague@example.test');
    Domain::member($this->a->tenant, $colleague);
    $this->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    expect(fn () => app(StartAttempt::class)->start(new Actor($this->a->tenant, $colleague), $this->a->request(), Dispatch::certificate(), [], Hub::ORIGIN))
        ->toThrow(fn (DomainRefused $e) => $e->refusal->value === 'not_found');
    expect(DB::table('signing_attempts')->count())->toBe(1);
});

it('is a stage-gated action: only the testing mode lets this build start an attempt', function (): void {
    config()->set('signport.operating_mode', 'development');
    $request = $this->a->request();

    expect(fn () => app(StartAttempt::class)->start($this->a->actor(), $request, Dispatch::certificate(), [], Hub::ORIGIN))
        ->toThrow(ActionRefused::class);
    expect(DB::table('signing_attempts')->count())->toBe(0)->and($this->engine->log())->toBe([]);
});

it('creates, binds and awaits consent with one stable key and the canonical body', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $preparation = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $preparation)]]);

    $end = Dispatch::dispatcher()->create($this->a->tenant, $attempt);

    expect($end)->toBe(CreateEnd::Bound)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create created'])
        ->and(Dispatch::requestState($attempt))->toBe('bound')
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent');
    $bound = DB::selectOne('SELECT preparation_id, request_body_sha256, engine_idempotency_key FROM engine_preparations WHERE attempt_id = ?', [$attempt]);
    expect($bound->preparation_id)->toBe($preparation);
    $sent = Dispatch::creates($this->engine);
    expect($sent)->toHaveCount(1)
        ->and(hash('sha256', $sent[0]['body']))->toBe($bound->request_body_sha256)
        ->and($sent[0]['headers']['idempotency-key'])->toBe([$bound->engine_idempotency_key])
        ->and($sent[0]['headers']['authorization'])->toBe(['Bearer '.Dispatch::TOKEN]);
    // Neither the token nor certificate material is in the audit log.
    $audit = json_encode(DB::table('audit_events')->get()->all());
    expect($audit)->not->toContain(Dispatch::TOKEN)->and($audit)->not->toContain(Dispatch::certificate());
});

/** @return array<string, array{Closure, CreateEnd, list<string>, string, string, int}> */
function dsOutcomes(): array
{
    $created = fn (string $a, string $p, array $o = []) => ['status' => 201, 'body' => Dispatch::created($a, $p, $o)];
    $error = fn (int $status, string $code, array $headers = []) => ['status' => $status, 'body' => Dispatch::error($code)] + ($headers === [] ? [] : ['headers' => $headers]);

    return [
        '201 is created and bound' => [fn ($a, $p) => [$created($a, $p)], CreateEnd::Bound, ['1 create created'], 'bound', 'awaiting_consent', 0],
        '429 then 201' => [fn ($a, $p) => [$error(429, 'RATE_LIMITED', ['Retry-After' => '1']), $created($a, $p)], CreateEnd::Bound,
            ['1 create retry_later', '2 create created'], 'bound', 'awaiting_consent', 1],
        '503 then 201' => [fn ($a, $p) => [$error(503, 'SERVICE_UNAVAILABLE'), $created($a, $p)], CreateEnd::Bound,
            ['1 create unknown', '2 create created'], 'bound', 'awaiting_consent', 1],
        'a reset connection then 201' => [fn ($a, $p) => [['status' => 201, 'reset' => true], $created($a, $p)], CreateEnd::Bound,
            ['1 create unknown', '2 create created'], 'bound', 'awaiting_consent', 1],
        'an undeclared 200 is not a creation' => [fn ($a, $p) => [['status' => 200, 'body' => Dispatch::created($a, $p)], $created($a, $p)], CreateEnd::Bound,
            ['1 create unknown', '2 create created'], 'bound', 'awaiting_consent', 1],
        '201 with an invalid body' => [fn ($a, $p) => [['status' => 201, 'body' => '{"preparation_id":"x"}']], CreateEnd::Incident,
            ['1 create unknown'], 'reserved', 'reconciliation_required', 0],
        '201 for another document' => [fn ($a, $p) => [$created($a, $p, ['document_sha256' => str_repeat('f', 64)])], CreateEnd::Incident,
            ['1 create unknown'], 'reserved', 'reconciliation_required', 0],
        '201 for another certificate' => [fn ($a, $p) => [$created($a, $p, ['certificate_sha256' => str_repeat('f', 64)])], CreateEnd::Incident,
            ['1 create unknown'], 'reserved', 'reconciliation_required', 0],
        '201 with another expiry' => [fn ($a, $p) => [$created($a, $p, ['expires_at' => '2099-01-01T00:00:00Z'])], CreateEnd::Incident,
            ['1 create unknown'], 'reserved', 'reconciliation_required', 0],
        '201 that is not prepared is cleanup only' => [fn ($a, $p) => [$created($a, $p, ['status' => 'completed'])], CreateEnd::CleanupOnly,
            ['1 create created'], 'bound_for_cleanup', 'preparing', 0],
        '422 with nothing earlier fails the attempt' => [fn ($a, $p) => [$error(422, 'DOCUMENT_HASH_MISMATCH')], CreateEnd::Refused,
            ['1 create refused'], 'reserved', 'failed', 0],
        '401 is definitive too' => [fn ($a, $p) => [$error(401, 'UNAUTHENTICATED')], CreateEnd::Refused,
            ['1 create refused'], 'reserved', 'failed', 0],
        '422 after a reset needs reconciliation' => [fn ($a, $p) => [['status' => 201, 'reset' => true], $error(422, 'CERTIFICATE_INVALID')],
            CreateEnd::ReconciliationRequired, ['1 create unknown', '2 create refused'], 'reserved', 'reconciliation_required', 1],
        '409 is a conflict' => [fn ($a, $p) => [$error(409, 'IDEMPOTENCY_CONFLICT')], CreateEnd::ReconciliationRequired,
            ['1 create conflict'], 'reserved', 'reconciliation_required', 0],
        '409 after a 503 keeps both' => [fn ($a, $p) => [$error(503, 'SERVICE_UNAVAILABLE'), $error(409, 'IDEMPOTENCY_CONFLICT')], CreateEnd::ReconciliationRequired,
            ['1 create unknown', '2 create conflict'], 'reserved', 'reconciliation_required', 1],
    ];
}

it('decides each answer by the outcome table', function (string $case): void {
    [$script, $end, $dispatches, $state, $status, $sleeps] = dsOutcomes()[$case];
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script($script($attempt, Dispatch::newId()));
    $waited = [];

    $result = Dispatch::dispatcher(function (float $seconds) use (&$waited): void {
        $waited[] = $seconds;
    })->create($this->a->tenant, $attempt);

    expect($result)->toBe($end)
        ->and(Dispatch::dispatches($attempt))->toBe($dispatches)
        ->and(Dispatch::requestState($attempt))->toBe($state)
        ->and(Dispatch::attemptStatus($attempt))->toBe($status)
        ->and($waited)->toHaveCount($sleeps);
    // Every send of this attempt carried the same key and the same bytes.
    $sent = Dispatch::creates($this->engine);
    expect(array_unique(array_map(fn (array $r): string => $r['headers']['idempotency-key'][0], $sent)))->toHaveCount(1)
        ->and(array_unique(array_column($sent, 'body')))->toHaveCount(1)
        ->and($sent)->toHaveCount(count($dispatches));
    // Uncertainty is never erased: no earlier unknown dispatch changed.
    $unknown = array_values(array_filter($dispatches, fn (string $d) => str_ends_with($d, 'unknown')));
    expect(array_intersect($unknown, Dispatch::dispatches($attempt)))->toBe($unknown);
})->with(array_keys(dsOutcomes()));

it('audits what happened without any certificate material', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 201, 'reset' => true], ['status' => 422, 'body' => Dispatch::error('CERTIFICATE_INVALID')]]);

    Dispatch::dispatcher(fn (float $s) => null)->create($this->a->tenant, $attempt);

    expect(Domain::events($attempt))->toBe(['engine.dispatch_unknown', 'attempt.reconciliation_required']);
    $held = DB::selectOne('SELECT integrity_hold, failure_code FROM signing_attempts WHERE id = ?', [$attempt]);
    expect($held->integrity_hold)->toBeTrue()->and($held->failure_code)->toBe('engine_refused_after_uncertainty');
});

it('opens an attempt incident for a conflict and for an answer that does not match', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 409, 'body' => Dispatch::error('IDEMPOTENCY_CONFLICT')]]);
    Dispatch::dispatcher()->create($this->a->tenant, $attempt);

    expect(DB::table('engine_integrity_incidents')->pluck('kind')->all())->toBe(['idempotency_conflict'])
        ->and(Domain::events($attempt))->toContain('engine.integrity_incident');
});

// ------------------------------------------------------------------ the horizon and the clocks

/** @return array{Closure, Closure, ArrayObject<int, float>} a monotonic clock that only the sleeper advances, its sleeper and the recorded waits */
function dsFakeTime(): array
{
    $now = 0;
    $waits = new ArrayObject;

    return [
        function () use (&$now): int {
            return $now;
        },
        function (float $seconds) use (&$now, $waits): void {
            $waits[] = $seconds;
            $now += (int) ($seconds * 1_000_000_000);
        },
        $waits,
    ];
}

it('retries within the horizon with the documented backoff and then leaves the attempt unresolved', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 503, 'body' => Dispatch::error('SERVICE_UNAVAILABLE', true), 'repeat' => true]]);
    [$clock, $sleep, $recorded] = dsFakeTime();

    $end = Dispatch::dispatcher($sleep, $clock)->create($this->a->tenant, $attempt);

    expect($end)->toBe(CreateEnd::Expired)
        ->and(Dispatch::requestState($attempt))->toBe('unresolved')
        ->and(Dispatch::attemptStatus($attempt))->toBe('expired')
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('failure_code'))->toBe('engine_outcome_unknown')
        ->and(array_unique(array_map(fn (string $d) => substr($d, strrpos($d, ' ') + 1), Dispatch::dispatches($attempt))))->toBe(['unknown'])
        ->and(Domain::events($attempt))->toContain('attempt.expired');
    // 2, 4, 8, 16, 30, 30 ... each with up to 20 % jitter, and the whole schedule inside the 540 s that remain.
    $base = [2.0, 4.0, 8.0, 16.0, 30.0];
    $waits = $recorded->getArrayCopy();
    foreach ($waits as $i => $wait) {
        $expected = $base[min($i, 4)];
        expect($wait)->toBeGreaterThanOrEqual($expected)->and($wait)->toBeLessThanOrEqual($expected * 1.2 + 0.001);
    }
    expect(array_sum($waits))->toBeLessThan(540.0)->and(count($waits))->toBeGreaterThanOrEqual(6)
        ->and(count(Dispatch::creates($this->engine)))->toBe(count($waits) + 1);
});

it('closes a claim as unknown, and sends nothing, when the monotonic deadline is already spent after the claim', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 201, 'body' => '{}']]);
    $reads = 0;
    $clock = function () use (&$reads): int {
        return $reads++ === 0 ? 0 : 10_000_000_000_000; // the deadline is created at 0 and is spent by the next read
    };

    $end = Dispatch::dispatcher(null, $clock)->create($this->a->tenant, $attempt);

    expect($end)->toBe(CreateEnd::Expired)->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown'])
        ->and(Dispatch::creates($this->engine))->toBe([])
        ->and(Dispatch::requestState($attempt))->toBe('unresolved');
});

it('does not sleep past the horizon for a Retry-After that would end beyond it', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 429, 'headers' => ['Retry-After' => '100000'], 'body' => Dispatch::error('RATE_LIMITED', true)]]);
    [$clock, $sleep, $recorded] = dsFakeTime();

    $end = Dispatch::dispatcher($sleep, $clock)->create($this->a->tenant, $attempt);

    expect($end)->toBe(CreateEnd::Expired)->and($recorded->getArrayCopy())->toBe([])
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create retry_later'])
        ->and(Dispatch::requestState($attempt))->toBe('unresolved');
});

it('does not send past the horizon, which the database clock decides', function (): void {
    $attempt = $this->a->attempt(null, ['expires_at' => Domain::in('30 seconds')]);
    $this->a->reserve($attempt);

    $end = Dispatch::dispatcher()->create($this->a->tenant, $attempt);

    expect($end)->toBe(CreateEnd::Expired)->and(DB::table('engine_dispatches')->count())->toBe(0)
        ->and($this->engine->log())->toBe([])->and(Dispatch::requestState($attempt))->toBe('unresolved');
});

it('does not send when the Engine would no longer hold the key for the whole request', function (): void {
    $attempt = $this->a->attempt();
    $this->a->reserve($attempt);
    DB::unprepared('ALTER TABLE engine_preparations DISABLE TRIGGER USER');
    DB::update("UPDATE engine_preparations SET first_requested_at = clock_timestamp() - interval '86000 seconds' WHERE attempt_id = ?", [$attempt]);
    DB::unprepared('ALTER TABLE engine_preparations ENABLE TRIGGER USER');

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Expired)
        ->and(DB::table('engine_dispatches')->count())->toBe(0)->and($this->engine->log())->toBe([]);
});

it('is not moved by the application clock', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);
    Carbon::setTestNow(now()->addYears(10));

    try {
        $end = Dispatch::dispatcher()->create($this->a->tenant, $attempt);
    } finally {
        Carbon::setTestNow();
    }

    expect($end)->toBe(CreateEnd::Bound);
});

it('validates the assumed Engine timing at construction', function (int $lifetime, int $deadline, int $retention, bool $valid): void {
    $build = fn () => new EngineTiming($lifetime, $deadline, $retention);
    $valid ? expect($build()->tau())->toBe($deadline + 10) : expect($build)->toThrow(InvalidArgumentException::class);
})->with([
    'the defaults' => [600, 120, 86400, true],
    'the longest lifetime' => [900, 120, 86400, true],
    'a lifetime above 900' => [901, 120, 86400, false],
    'a lifetime too short to consent' => [119, 120, 86400, false],
    'a deadline below 5' => [600, 4, 86400, false],
    'a deadline above 900' => [600, 901, 86400, false],
    'a retention below 3600' => [600, 120, 3599, false],
    'the smallest retention' => [600, 120, 3600, true],
]);

// ------------------------------------------------------------------ cancellation, late results, cleanup

/** A creation that is in progress when the user cancels: the first send is uncertain, the cancel lands during the wait, the next answer is the 201. */
function dsCancelMidCreate(string $attempt, string $preparation): CreateEnd
{
    Dispatch::script([
        ['status' => 503, 'body' => Dispatch::error('SERVICE_UNAVAILABLE', true)],
        ['status' => 201, 'body' => Dispatch::created($attempt, $preparation)],
    ]);

    return Dispatch::dispatcher(function (float $seconds) use ($attempt): void {
        app(SigningWorkflow::class)->cancelAttempt(test()->a->actor(), $attempt);
    })->create(test()->a->tenant, $attempt);
}

it('learns the id of a preparation created during cancellation, binds it for cleanup only and deletes it', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $preparation = Dispatch::newId();

    expect(dsCancelMidCreate($attempt, $preparation))->toBe(CreateEnd::CleanupOnly)
        ->and(Dispatch::attemptStatus($attempt))->toBe('cancelled')
        ->and(Dispatch::requestState($attempt))->toBe('bound_for_cleanup');

    $this->engine->script('DELETE', "/v1/pdf/preparations/$preparation", [['status' => 200, 'body' => json_encode(['preparation_id' => $preparation, 'status' => 'cancelled'])]]);
    expect(Dispatch::dispatcher()->delete($this->a->tenant, $attempt))->toBe(DeleteEnd::Deleted)
        ->and(Dispatch::dispatcher()->delete($this->a->tenant, $attempt))->toBe(DeleteEnd::NotNeeded)
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('engine_cancel_confirmed_at'))->not->toBeNull()
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create created', '3 delete deleted'])
        ->and(Dispatch::attemptStatus($attempt))->toBe('cancelled');
    $deletes = array_filter($this->engine->log(), fn (array $r): bool => $r['method'] === 'DELETE');
    expect($deletes)->toHaveCount(1);
});

it('sends no first create for an attempt cancelled before any send, even with a cleanup request', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::NotDispatched)
        ->and(Dispatch::creates($this->engine))->toBe([])->and(Dispatch::dispatches($attempt))->toBe([]);
});

it('does not learn a cancelled attempt\'s preparation while it is held, has an incident or its tenant is not active', function (string $case): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 503, 'body' => Dispatch::error('SERVICE_UNAVAILABLE', true)]]);
    $first = Dispatch::dispatcher(function (float $seconds) use ($attempt, $case): void {
        app(SigningWorkflow::class)->cancelAttempt(test()->a->actor(), $attempt);
        if ($case === 'held') {
            DB::unprepared("ALTER TABLE signing_attempts DISABLE TRIGGER USER; UPDATE signing_attempts SET integrity_hold = true WHERE id = '$attempt'; ALTER TABLE signing_attempts ENABLE TRIGGER USER");
        } elseif ($case === 'incident') {
            DB::transaction(fn () => app(AttemptOutcomes::class)->openIncident(test()->a->tenant, $attempt, 'x'));
        } else {
            DB::update("UPDATE tenants SET status = 'suspended' WHERE id = ?", [test()->a->tenant]);
        }
    })->create($this->a->tenant, $attempt);
    $sent = count(Dispatch::creates($this->engine));

    expect($first)->toBe(CreateEnd::NotDispatched)->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown'])
        ->and(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::NotDispatched)
        ->and(count(Dispatch::creates($this->engine)))->toBe($sent);
})->with(['held', 'incident', 'tenant suspended']);

it('does not learn from a cancelled attempt without a cleanup request, or in another integrity generation', function (string $case): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 503, 'body' => Dispatch::error('SERVICE_UNAVAILABLE', true)]]);
    Dispatch::dispatcher(function (float $seconds) use ($attempt, $case): void {
        app(SigningWorkflow::class)->cancelAttempt(test()->a->actor(), $attempt);
        if ($case === 'no cleanup request') {
            DB::unprepared('ALTER TABLE engine_preparations DISABLE TRIGGER USER; UPDATE engine_preparations SET cancel_requested_at = NULL; ALTER TABLE engine_preparations ENABLE TRIGGER USER');
        } else {
            DB::unprepared('ALTER TABLE installation DISABLE TRIGGER USER; UPDATE installation SET integrity_generation = integrity_generation + 1; ALTER TABLE installation ENABLE TRIGGER USER');
        }
    })->create($this->a->tenant, $attempt);
    $sent = count(Dispatch::creates($this->engine));

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::NotDispatched)
        ->and(count(Dispatch::creates($this->engine)))->toBe($sent);
})->with(['no cleanup request', 'another generation']);

it('does not send a first create that was claimed before the attempt was cancelled', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);
    $checkpoints = new class($this->a, $attempt) implements Checkpoints
    {
        public function __construct(private object $domain, private string $attempt) {}

        public function reached(string $point): void
        {
            if ($point === 'engine.after_claim') {
                app(SigningWorkflow::class)->cancelAttempt($this->domain->actor(), $this->attempt);
            }
        }
    };

    $end = Dispatch::dispatcher(null, null, $checkpoints)->create($this->a->tenant, $attempt);

    expect($end)->toBe(CreateEnd::Superseded)->and(Dispatch::creates($this->engine))->toBe([])
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown']);
});

it('does not bind a preparation after its incident is cleared, because the attempt is held', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $id = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $id, ['document_sha256' => str_repeat('f', 64)])]]);
    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Incident)
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required');
    DB::unprepared("UPDATE engine_integrity_incidents SET status = 'cleared', cleared_at = clock_timestamp(), cleared_by = 'test'");
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $id)]]);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->not->toBe(CreateEnd::Bound)
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required');
});

it('holds the attempt when an answer handed to the binding does not echo the request', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $version = DB::selectOne('SELECT state_version FROM signing_attempts WHERE id = ?', [$attempt])->state_version;
    $answer = new Preparation($id = Dispatch::newId(), 'prepared', ...array_values(array_diff_key(
        json_decode(Dispatch::created($attempt, $id, ['document_sha256' => str_repeat('f', 64)]), true), ['preparation_id' => 1, 'status' => 1],
    )));

    expect(app(PreparationBinding::class)->bind($this->a->tenant, $attempt, $answer, $version))->toBe(CreateEnd::Incident)
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required')->and(Dispatch::requestState($attempt))->toBe('reserved');
});

it('refuses to run inside a transaction', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);

    expect(fn () => DB::transaction(fn () => Dispatch::dispatcher()->create($this->a->tenant, $attempt)))->toThrow(LogicException::class)
        ->and(Dispatch::creates($this->engine))->toBe([]);
});

it('sends no create for a cancelled attempt nobody wants cleaned', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    DB::update("UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), state_version = 1 WHERE id = ?", [$attempt]);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::NotDispatched)
        ->and(Dispatch::creates($this->engine))->toBe([]);
});

/** @return array<string, array{Closure}> */
function dsLate(): array
{
    return [
        'the attempt expired' => [fn (string $a) => DB::update("UPDATE signing_attempts SET status = 'expired', failure_code = 'late', state_version = 1 WHERE id = ?", [$a])],
        'the attempt was cancelled' => [fn (string $a) => DB::update("UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), state_version = 1 WHERE id = ?", [$a])],
        'the attempt needs reconciliation' => [fn (string $a) => DB::update("UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, state_version = 1 WHERE id = ?", [$a])],
        'the attempt is held' => [fn (string $a) => DB::update('UPDATE signing_attempts SET integrity_hold = true WHERE id = ?', [$a])],
        'the reservation became historical (restore)' => [fn (string $a) => DB::update("UPDATE engine_preparations SET request_state = 'historical' WHERE attempt_id = ?", [$a])],
        'the reservation was left unresolved' => [fn (string $a) => DB::update("UPDATE engine_preparations SET request_state = 'unresolved' WHERE attempt_id = ?", [$a])],
        'an incident is open' => [fn (string $a) => DB::insert("INSERT INTO engine_integrity_incidents (incident_key, scope, tenant_id, attempt_id, kind, status, opened_integrity_generation, detected_at) SELECT ?, 'attempt', tenant_id, id, 'x', 'open', 0, clock_timestamp() FROM signing_attempts WHERE id = ?", [str_repeat('1', 64), $a])],
    ];
}

it('only records a late success for cleanup and never reactivates the attempt', function (string $case): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $before = DB::selectOne('SELECT status, state_version, integrity_hold FROM signing_attempts WHERE id = ?', [$attempt]);
    dsLate()[$case][0]($attempt);
    $held = DB::selectOne('SELECT status, state_version, integrity_hold FROM signing_attempts WHERE id = ?', [$attempt]);
    $answer = new Preparation($id = Dispatch::newId(), 'prepared', ...array_values(array_diff_key(
        json_decode(Dispatch::created($attempt, $id), true), ['preparation_id' => 1, 'status' => 1],
    )));

    $end = app(PreparationBinding::class)->bind($this->a->tenant, $attempt, $answer, $before->state_version);

    $after = DB::selectOne('SELECT status, state_version, integrity_hold FROM signing_attempts WHERE id = ?', [$attempt]);
    expect($end)->toBe(CreateEnd::CleanupOnly)->and($after)->toEqual($held)
        ->and(Dispatch::requestState($attempt))->toBe('bound_for_cleanup')
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->toBe($id)
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('cancel_requested_at'))->not->toBeNull();
})->with(array_keys(dsLate()));

it('binds a preparation once: the same id again is a no-op, another one is an incident', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $first = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $first)]]);
    Dispatch::dispatcher()->create($this->a->tenant, $attempt);
    $answer = fn (string $id) => new Preparation($id, 'prepared', ...array_values(array_diff_key(json_decode(Dispatch::created($attempt, $id), true), ['preparation_id' => 1, 'status' => 1])));
    $binding = app(PreparationBinding::class);

    expect($binding->bind($this->a->tenant, $attempt, $answer($first), 1))->toBe(CreateEnd::AlreadyBound)
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent');
    expect($binding->bind($this->a->tenant, $attempt, $answer(Dispatch::newId()), 1))->toBe(CreateEnd::ReconciliationRequired)
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required')
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->toBe($first)
        ->and(DB::table('engine_integrity_incidents')->pluck('kind')->all())->toBe(['second_preparation']);
});

it('keeps a binding that is too short on life for cleanup only', function (int $seconds): void {
    $attempt = $this->a->attempt(null, ['expires_at' => DB::selectOne("SELECT date_trunc('second', clock_timestamp() + make_interval(secs => ?)) AS t", [$seconds])->t]);
    $this->a->reserve($attempt);
    DB::update('UPDATE signing_attempts SET certificate_sha256 = ? WHERE id = ?', [str_repeat('c', 64), $attempt]);
    $expires = DB::selectOne("SELECT to_char(requested_expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS e FROM engine_preparations WHERE attempt_id = ?", [$attempt])->e;
    $answer = new Preparation($id = Dispatch::newId(), 'prepared', ...array_values(array_diff_key(
        json_decode(Dispatch::created($attempt, $id, ['certificate_sha256' => str_repeat('c', 64), 'expires_at' => $expires]), true), ['preparation_id' => 1, 'status' => 1],
    )));

    expect(app(PreparationBinding::class)->bind($this->a->tenant, $attempt, $answer, 0))->toBe(CreateEnd::CleanupOnly)
        ->and(Dispatch::attemptStatus($attempt))->toBe('preparing');
})->with([30, 50]); // 50 s is long enough for the attempt (40 s) and not for the Engine's preparation (60 s)

it('binds only for the attempt version the dispatch started from', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $version = DB::selectOne('SELECT state_version FROM signing_attempts WHERE id = ?', [$attempt])->state_version;
    $answer = new Preparation($id = Dispatch::newId(), 'prepared', ...array_values(array_diff_key(
        json_decode(Dispatch::created($attempt, $id), true), ['preparation_id' => 1, 'status' => 1],
    )));

    expect(app(PreparationBinding::class)->bind($this->a->tenant, $attempt, $answer, $version + 1))->toBe(CreateEnd::CleanupOnly)
        ->and(Dispatch::attemptStatus($attempt))->toBe('preparing')->and(Dispatch::requestState($attempt))->toBe('bound_for_cleanup');
});

// ------------------------------------------------------------------ delete outcomes

/** @return array<string, array{array<string, mixed>, DeleteEnd, string}> */
function dsDeletes(): array
{
    return [
        '404 is a refusal' => [['status' => 404, 'body' => Dispatch::error('NOT_FOUND')], DeleteEnd::Refused, 'refused'],
        '409 is a conflict and an incident' => [['status' => 409, 'body' => Dispatch::error('CONFLICT')], DeleteEnd::Conflict, 'conflict'],
        '401 is a refusal' => [['status' => 401, 'body' => Dispatch::error('UNAUTHENTICATED')], DeleteEnd::Refused, 'refused'],
    ];
}

it('classifies each answer to a delete', function (string $case): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $id = Dispatch::newId();
    dsCancelMidCreate($attempt, $id);
    [$answer, $end, $outcome] = dsDeletes()[$case];
    $this->engine->script('DELETE', "/v1/pdf/preparations/$id", [$answer]);

    expect(Dispatch::dispatcher()->delete($this->a->tenant, $attempt))->toBe($end)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create created', "3 delete $outcome"])
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('engine_cancel_confirmed_at'))->toBeNull();
})->with(array_keys(dsDeletes()));

it('retries a delete after a 503 and never sends one nobody asked for', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $id = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $id)]]);
    Dispatch::dispatcher()->create($this->a->tenant, $attempt);
    expect(Dispatch::dispatcher()->delete($this->a->tenant, $attempt))->toBe(DeleteEnd::NotDispatched);

    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);
    $this->engine->script('DELETE', "/v1/pdf/preparations/$id", [['status' => 503, 'body' => Dispatch::error('SERVICE_UNAVAILABLE')],
        ['status' => 200, 'body' => json_encode(['preparation_id' => $id, 'status' => 'cancelled'])]]);
    expect(Dispatch::dispatcher(fn (float $s) => null)->delete($this->a->tenant, $attempt))->toBe(DeleteEnd::Deleted)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create created', '2 delete unknown', '3 delete deleted']);
});

// ------------------------------------------------------------------ isolation and integrity

it('never dispatches for another tenant', function (): void {
    $other = Domain::tenant('b');
    [$attempt] = Dispatch::start($this->a, $this->engine);

    expect(fn () => Dispatch::dispatcher()->create($other->tenant, $attempt))->toThrow(UnexpectedValueException::class);
    expect(DB::table('engine_dispatches')->count())->toBe(0)->and(Dispatch::creates($this->engine))->toBe([]);
});

it('does not send material that was damaged or removed', function (string $how): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    if ($how === 'damaged') {
        DB::unprepared("ALTER TABLE engine_preparations DISABLE TRIGGER USER; UPDATE engine_preparations SET request_material_enc = '\\x41'::bytea; ALTER TABLE engine_preparations ENABLE TRIGGER USER");
    } else {
        DB::unprepared('ALTER TABLE engine_preparations DISABLE TRIGGER USER; UPDATE engine_preparations SET request_material_enc = NULL; ALTER TABLE engine_preparations ENABLE TRIGGER USER');
    }

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Incident)
        ->and(DB::table('engine_dispatches')->count())->toBe(0)->and(Dispatch::creates($this->engine))->toBe([])
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required');
})->with(['damaged', 'removed']);

it('does not send a request whose stored hash no longer matches the sealed material', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    DB::unprepared("ALTER TABLE engine_preparations DISABLE TRIGGER USER; UPDATE engine_preparations SET request_body_sha256 = repeat('0', 64); ALTER TABLE engine_preparations ENABLE TRIGGER USER");

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Incident)
        ->and(DB::table('engine_dispatches')->count())->toBe(0)->and(Dispatch::creates($this->engine))->toBe([]);
});

it('refuses to dispatch while the operating mode forbids it', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    config()->set('signport.operating_mode', 'development');

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::NotDispatched)
        ->and(DB::table('engine_dispatches')->count())->toBe(0);
});
