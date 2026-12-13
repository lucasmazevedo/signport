<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\DomainRefused;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\EngineObservations;
use App\Domain\Engine\IntegrityIncidents;
use App\Domain\Signatures\SigningWorkflow;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\MonotonicDeadline;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Postgres;
use Tests\Support\TransportFixture;

beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->domain = Domain::tenant('observation');
    $this->engine = TransportFixture::fresh();
    Dispatch::point($this->engine->url());
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @param list<array{string, int, int}> $observations */
function persistObservations(Domain $domain, string $attempt, array $observations): void
{
    $db = app(Connection::class);
    foreach ($observations as [$state, $request, $response]) {
        Locks::decision($db, function () use ($domain, $attempt, $state, $request, $response): void {
            DB::select('SELECT id FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$domain->tenant, $attempt]);
            $prep = Row::of(DB::selectOne('SELECT * FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE',
                [$domain->tenant, $attempt]));
            app(EngineObservations::class)->record($prep, $request, $response,
                $state === 'not_found' ? 'not_found' : 'observed', $state === 'not_found' ? null : $state);
        }, writeInstallation: true);
    }
}

/** @param list<array{string, int, int}> $observations
 * @return list<string>
 */
function unprunedPairs(array $observations): array
{
    $reach = [
        'prepared' => ['prepared', 'completing', 'completed', 'failed', 'cancelled', 'expired'],
        'completing' => ['completing', 'completed', 'failed'],
        'completed' => ['completed'],
        'failed' => ['failed'],
        'cancelled' => ['cancelled'],
        'expired' => ['expired'],
        'not_found' => ['not_found'],
    ];
    $pairs = [];
    foreach ($observations as [$from, , $response]) {
        foreach ($observations as [$to, $request]) {
            if ($response < $request && ! in_array($to, $reach[$from], true)) {
                $pairs["$from:$to"] = true;
            }
        }
    }
    $result = array_keys($pairs);
    sort($result);

    return $result;
}

/** @param list<array{string, int, int}> $rows
 * @return Generator<int, list<array{string, int, int}>>
 */
function observationPermutations(array $rows): Generator
{
    if ($rows === []) {
        yield [];

        return;
    }
    foreach ($rows as $offset => $row) {
        $rest = $rows;
        array_splice($rest, $offset, 1);
        foreach (observationPermutations($rest) as $tail) {
            yield [$row, ...$tail];
        }
    }
}

/** @return list<string> */
function evidencePairs(string $attempt): array
{
    $pairs = DB::select(
        "SELECT DISTINCT (e.details->>'from_state') || ':' || (e.details->>'to_state') AS pair
         FROM engine_incident_evidence e JOIN engine_observations o ON o.id = e.observation_id
         WHERE o.attempt_id = ? ORDER BY pair",
        [$attempt],
    );

    return array_map(static fn (object $row): string => Row::of($row)->string('pair'), $pairs);
}

it('agrees with the unpruned reference at every insertion on every generated ordering', function (): void {
    $samples = [
        ['completing', 1, 5],
        ['prepared', 2, 9], // overlaps completing
        ['cancelled', 7, 11], // forbidden after completing, although it is terminal
        ['not_found', 12, 13],
    ];
    foreach (observationPermutations($samples) as $permutation) {
        $attempt = $this->domain->prepared();
        $prefix = [];
        foreach ($permutation as $observation) {
            persistObservations($this->domain, $attempt, [$observation]);
            $prefix[] = $observation;
            expect(evidencePairs($attempt))->toBe(unprunedPairs($prefix));
        }
    }
});

it('retains both extremal witnesses beyond 64 observations', function (): void {
    $attempt = $this->domain->prepared();
    $rows = [['cancelled', 200, 201]];
    for ($i = 1; $i <= 70; $i++) {
        $rows[] = ['completing', 2 * $i, 2 * $i + 1];
    }
    $rows[] = ['prepared', 195, 202];
    persistObservations($this->domain, $attempt, $rows);

    expect(evidencePairs($attempt))->toBe(unprunedPairs($rows))
        ->and(DB::table('engine_observation_state_summary')->count())->toBe(3)
        ->and(DB::table('engine_observations')->count())->toBe(72);
});

it('records a divergent immutable response even without a state regression', function (): void {
    [$attempt] = Dispatch::start($this->domain, $this->engine);
    $preparation = Dispatch::newId();
    $created = Dispatch::created($attempt, $preparation);
    Dispatch::script([['status' => 201, 'body' => $created]]);
    expect(Dispatch::dispatcher()->create($this->domain->tenant, $attempt))->toBe(CreateEnd::Bound);

    $path = "/v1/pdf/preparations/$preparation";
    $this->engine->script('GET', $path, [
        ['status' => 200, 'body' => '{"bad":true}'],
        ['status' => 200, 'body' => str_replace((string) json_encode(base64_encode(hash('sha256', 'a', true))), (string) json_encode(base64_encode(hash('sha256', 'different', true))), $created)],
    ]);
    $observations = app(EngineObservations::class);
    $observations->read($this->domain->tenant, $attempt, new MonotonicDeadline(10));
    expect(DB::table('engine_integrity_incidents')->count())->toBe(0);
    $observations->read($this->domain->tenant, $attempt, new MonotonicDeadline(10));
    expect(DB::table('engine_observations')->orderBy('request_seq')->pluck('outcome')->all())->toBe(['observed', 'invalid', 'observed'])
        ->and(DB::table('engine_integrity_incidents')->pluck('kind')->all())->toBe(['immutable_divergence'])
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('integrity_hold'))->toBeTrue();
});

it('leaves a global gate closed until all incidents are cleared and permanently ages out old attempts', function (): void {
    $untouched = $this->domain->prepared();
    $attempt = $this->domain->prepared();
    app(SigningWorkflow::class)->cancelAttempt($this->domain->actor(), $attempt);
    persistObservations($this->domain, $attempt, [
        ['completing', 1, 2], ['cancelled', 3, 4], ['prepared', 5, 6], ['prepared', 7, 8],
    ]);
    $incidents = DB::table('engine_integrity_incidents')->where('scope', 'global')->orderBy('opened_integrity_generation')->pluck('id')->all();
    expect($incidents)->toHaveCount(3)
        ->and(DB::table('installation')->value('integrity_generation'))->toBe(3)
        ->and(Domain::status('signing_attempts', $attempt))->toBe('cancelled');
    foreach ($incidents as $offset => $id) {
        $args = ['incident' => $id, '--operator' => 'test'];
        expect(Artisan::call('signport:engine:incident:clear', $args + ['--remediated' => true]))->toBe(1);
        foreach (['ack', 'investigate', 'resolve'] as $action) {
            Hub::must('signport:engine:incident:'.$action, $args + ($action === 'resolve' ? ['--resolution' => 'test evidence'] : []));
            expect(app(IntegrityIncidents::class)->globalGateClosed())->toBeTrue();
        }
        expect(Artisan::call('signport:engine:incident:clear', $args))->toBe(1);
        Hub::must('signport:engine:incident:clear', $args + ['--remediated' => true]);
        expect(app(IntegrityIncidents::class)->globalGateClosed())->toBe($offset < 2);
    }
    expect(fn () => app(Consents::class)->preview($this->domain->actor(), $untouched))->toThrow(DomainRefused::class);
    Hub::must('signport:engine:incident:materialize');
    Hub::must('signport:engine:incident:materialize');
    expect(Domain::status('signing_attempts', $untouched))->toBe('reconciliation_required');
});

it('blocks a decision on L1 until the observation and generation commit together', function (): void {
    [$attempt] = Dispatch::start($this->domain, $this->engine);
    $preparation = Dispatch::newId();
    $created = Dispatch::created($attempt, $preparation);
    Dispatch::script([['status' => 201, 'body' => $created]]);
    expect(Dispatch::dispatcher()->create($this->domain->tenant, $attempt))->toBe(CreateEnd::Bound);
    $path = "/v1/pdf/preparations/$preparation";
    $this->engine->script('GET', $path, [
        ['status' => 200, 'body' => str_replace('"prepared"', '"completing"', $created)],
        ['status' => 200, 'body' => $created],
    ]);
    app(EngineObservations::class)->read($this->domain->tenant, $attempt, new MonotonicDeadline(10));
    $untouched = $this->domain->prepared();
    $shown = app(Consents::class)->preview($this->domain->actor(), $untouched)->sha256;
    $blocker = Postgres::connect((string) getenv('DB_USERNAME'), (string) getenv('DB_PASSWORD'));
    $blocker->exec('BEGIN; LOCK TABLE audit_events IN EXCLUSIVE MODE');
    try {
        $observation = $this->hub->child(['ENGINE_BASE_URL' => $this->engine->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN],
            base_path('tests/Support/engine-child.php'), 'observe', $this->domain->tenant, $attempt);
        waitForObservationLocks(1);
        $consent = $this->hub->child([], base_path('tests/Support/domain-child.php'), 'record-shown', $this->domain->tenant, $this->domain->user, $untouched, $shown);
        waitForObservationLocks(2);
    } finally {
        $blocker->exec('COMMIT');
    }

    expect($observation->line())->toStartWith('observed ')
        ->and($consent->line())->toBe('refused conflict')
        ->and(DB::table('installation')->value('integrity_generation'))->toBe(1)
        ->and(DB::table('consents')->count())->toBe(0);
});

function waitForObservationLocks(int $count): void
{
    $limit = hrtime(true) + 10_000_000_000;
    // A caller inside a transaction would otherwise keep seeing its first snapshot of the activity view.
    while (DB::selectOne('SELECT pg_stat_clear_snapshot()') !== null && DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $count) {
        expect(hrtime(true))->toBeLessThan($limit, "expected $count blocked PostgreSQL sessions");
        usleep(2_000);
    }
}

it('keeps observations from different restore epochs unordered', function (): void {
    $attempt = $this->domain->prepared();
    persistObservations($this->domain, $attempt, [['cancelled', 1, 2]]);
    // A restored sequence can reuse a number. The previous epoch still has its own witness.
    DB::update('UPDATE installation SET restore_epoch = 1');
    $db = app(Connection::class);
    Locks::decision($db, function () use ($attempt): void {
        DB::select('SELECT id FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$this->domain->tenant, $attempt]);
        $prep = DB::selectOne('SELECT * FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE', [$this->domain->tenant, $attempt]);
        $prep->restore_epoch = 1;
        app(EngineObservations::class)->record(Row::of($prep), 4, 5, 'observed', 'prepared');
    }, writeInstallation: true);
    expect(evidencePairs($attempt))->toBe([])
        ->and(DB::table('engine_observation_state_summary')->orderBy('restore_epoch')->pluck('restore_epoch')->all())->toBe([0, 1]);
});

it('runs the lifecycle of an attempt incident only under the attempt row, and keeps the hold', function (): void {
    [$attempt] = Dispatch::start($this->domain, $this->engine);
    $preparation = Dispatch::newId();
    $created = Dispatch::created($attempt, $preparation);
    Dispatch::script([['status' => 201, 'body' => $created]]);
    expect(Dispatch::dispatcher()->create($this->domain->tenant, $attempt))->toBe(CreateEnd::Bound);
    $this->engine->script('GET', "/v1/pdf/preparations/$preparation", [
        ['status' => 200, 'body' => $created],
        ['status' => 200, 'body' => str_replace((string) json_encode(base64_encode(hash('sha256', 'a', true))), (string) json_encode(base64_encode(hash('sha256', 'different', true))), $created)],
    ]);
    $observer = app(EngineObservations::class);
    $observer->read($this->domain->tenant, $attempt, new MonotonicDeadline(10));
    $observer->read($this->domain->tenant, $attempt, new MonotonicDeadline(10));
    $incident = DB::table('engine_integrity_incidents')->where('scope', 'attempt')->value('id');
    expect($incident)->not->toBeNull();

    foreach ([['ack'], ['investigate'], ['resolve', '--resolution=test evidence'], ['clear']] as $step) {
        $before = DB::table('engine_integrity_incidents')->where('id', $incident)->value('status');
        DB::beginTransaction();
        DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR UPDATE', [$attempt]);
        $command = $this->hub->artisan('signport:engine:incident:'.$step[0], $incident, '--operator=test', ...array_slice($step, 1));
        waitForObservationLocks(1);
        expect(DB::table('engine_integrity_incidents')->where('id', $incident)->value('status'))->toBe($before);
        DB::rollBack();
        expect($command->wait())->toBe(0);
    }

    expect(DB::table('engine_integrity_incidents')->where('id', $incident)->value('status'))->toBe('cleared')
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('integrity_hold'))->toBeTrue();
});

it('keeps a new global incident open when another incident is concurrently cleared', function (): void {
    [$attempt] = Dispatch::start($this->domain, $this->engine);
    $preparation = Dispatch::newId();
    $created = Dispatch::created($attempt, $preparation);
    Dispatch::script([['status' => 201, 'body' => $created]]);
    expect(Dispatch::dispatcher()->create($this->domain->tenant, $attempt))->toBe(CreateEnd::Bound);
    $this->engine->script('GET', "/v1/pdf/preparations/$preparation", [
        ['status' => 200, 'body' => str_replace('"prepared"', '"completing"', $created)],
        ['status' => 200, 'body' => str_replace('"prepared"', '"cancelled"', $created)],
        ['status' => 200, 'body' => $created],
    ]);
    $observer = app(EngineObservations::class);
    $observer->read($this->domain->tenant, $attempt, new MonotonicDeadline(10));
    $observer->read($this->domain->tenant, $attempt, new MonotonicDeadline(10));
    $id = DB::table('engine_integrity_incidents')->value('id');
    $args = ['incident' => $id, '--operator' => 'test'];
    Hub::must('signport:engine:incident:ack', $args);
    Hub::must('signport:engine:incident:investigate', $args);
    Hub::must('signport:engine:incident:resolve', $args + ['--resolution' => 'test evidence']);

    $blocker = Postgres::connect((string) getenv('DB_USERNAME'), (string) getenv('DB_PASSWORD'));
    $blocker->exec('BEGIN; LOCK TABLE audit_events IN EXCLUSIVE MODE');
    try {
        $clear = $this->hub->artisan('signport:engine:incident:clear', $id, '--operator=test', '--remediated');
        waitForObservationLocks(1);
        $observe = $this->hub->child(['ENGINE_BASE_URL' => $this->engine->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN],
            base_path('tests/Support/engine-child.php'), 'observe', $this->domain->tenant, $attempt);
        waitForObservationLocks(2);
    } finally {
        $blocker->exec('COMMIT');
    }

    expect($clear->wait())->toBe(0)
        ->and($observe->line())->toStartWith('observed ')
        ->and(DB::table('engine_integrity_incidents')->where('id', $id)->value('status'))->toBe('cleared')
        ->and(DB::table('engine_integrity_incidents')->where('status', 'open')->count())->toBe(2)
        ->and(app(IntegrityIncidents::class)->globalGateClosed())->toBeTrue();
});

it('escalates immutable create divergence on two distinct attempts', function (): void {
    $divergent = str_repeat('a', 64);
    foreach ([1, 2] as $count) {
        [$attempt] = Dispatch::start($this->domain, $this->engine);
        Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId(), ['document_sha256' => $divergent])]]);
        expect(Dispatch::dispatcher()->create($this->domain->tenant, $attempt))->toBe(CreateEnd::Incident)
            ->and(DB::table('engine_observations')->where('attempt_id', $attempt)->value('outcome'))->toBe('invalid')
            ->and(DB::table('engine_integrity_incidents')->where('kind', 'immutable_divergence')->where('scope', 'attempt')->count())->toBe($count);
    }

    expect(app(IntegrityIncidents::class)->globalGateClosed())->toBeTrue()
        ->and(DB::table('installation')->value('integrity_generation'))->toBe(1);
});

it('records the first absence of a migrated binding and opens suspicion only on a repeated ordered absence', function (): void {
    $attempt = $this->domain->prepared();
    persistObservations($this->domain, $attempt, [['not_found', 10, 15], ['not_found', 5, 12]]);
    expect(DB::table('engine_integrity_incidents')->count())->toBe(0)
        ->and(Domain::status('signing_attempts', $attempt))->toBe('reconciliation_required');
    persistObservations($this->domain, $attempt, [['not_found', 20, 21]]);
    expect(DB::table('engine_integrity_incidents')->pluck('kind')->all())->toBe(['unexplained_absence'])
        ->and(app(IntegrityIncidents::class)->globalGateClosed())->toBeFalse();
});
