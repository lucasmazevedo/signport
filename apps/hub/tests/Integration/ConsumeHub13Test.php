<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Consumption;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\TransportFixture;

/**
 * HUB-13, P1.5 part (plan §20, AC-08, R4-07): 32 worker processes, each with its own PostgreSQL connection, consume
 * one token together, released by a barrier, 200 times with a recorded seed per run. No rate limiter is involved.
 * In every run the durable successful consumptions are zero or one and equal the success audit events; a healthy run
 * has exactly one of each and exactly one timely success. SIGNPORT_HUB13_ITERATIONS shortens development runs;
 * acceptance uses the default.
 */
const CONTENDERS = 32;

const BARRIER = 0x48554231;

beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('hub13');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @return list<Child> */
function workers(): array
{
    $workers = [];
    for ($i = 0; $i < CONTENDERS; $i++) {
        $workers[] = test()->hub->child(['PGAPPNAME' => 'hub13'], base_path('tests/Support/consume-child.php'), 'loop');
    }
    foreach ($workers as $worker) {
        expect($worker->line())->toBe('ready');
    }

    return $workers;
}

/**
 * One run: every worker holds the task, waits on the barrier, and is released at once.
 *
 * @param  list<Child>  $workers
 * @param  array<int, array<string, string>>  $faults  by worker
 * @param  list<array<string, string>>  $bodies  the request bodies, taken in turn by the workers
 * @return array<string, int> outcome => how many
 */
function race(array $workers, Consumption $issued, int $seed, array $faults = [], array $bodies = []): array
{
    mt_srand($seed);
    DB::select('SELECT pg_advisory_lock(?)', [BARRIER]);
    foreach ($workers as $index => $worker) {
        $body = $bodies === [] ? $issued->body() : $bodies[$index % count($bodies)];
        $worker->send((string) json_encode(['body' => $body, 'barrier' => BARRIER, 'delay' => mt_rand(0, 2000),
            'faults' => (object) ($faults[$index] ?? [])]));
    }
    for ($i = 0; DB::scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = ? AND NOT granted", [BARRIER]) < CONTENDERS; $i++) {
        if ($i > 2000) {
            throw new RuntimeException('the workers did not reach the barrier');
        }
        usleep(2_000);
    }
    DB::select('SELECT pg_advisory_unlock(?)', [BARRIER]);
    $outcomes = [];
    foreach ($workers as $worker) {
        $line = $worker->line();
        $outcome = str_starts_with($line, 'ok ') ? 'ok' : $line;
        $outcomes[$outcome] = ($outcomes[$outcome] ?? 0) + 1;
    }

    return $outcomes;
}

/** @return array{int, int} durable successful consumptions of the authorization, and their audit events */
function durable(Consumption $issued): array
{
    return [
        DB::table('local_authorizations')->where('id', $issued->authorization)->where('status', 'consumed')->count(),
        DB::table('audit_events')->where('event_type', 'authorization.consumed')->where('target_id', $issued->authorization)->count(),
    ];
}

it('commits exactly one consumption per healthy run of 32 simultaneous contenders', function (): void {
    $iterations = (int) (getenv('SIGNPORT_HUB13_ITERATIONS') ?: 200);
    $workers = workers();
    $base = random_int(1, 1_000_000_000);
    $totals = [];
    for ($run = 0; $run < $iterations; $run++) {
        $issued = Consumption::issued($this->domain);
        $seed = $base + $run;
        $outcomes = race($workers, $issued, $seed);

        $context = "seed $seed, run $run: ".json_encode($outcomes);
        expect(durable($issued))->toBe([1, 1], $context)->and($outcomes['ok'] ?? 0)->toBe(1, $context)
            ->and(array_diff(array_keys($outcomes), ['ok', 'refused REPLAY consumed', 'refused SERVICE_UNAVAILABLE database']))->toBe([], $context);
        foreach ($outcomes as $outcome => $count) {
            $totals[$outcome] = ($totals[$outcome] ?? 0) + $count;
        }
    }
    expect(DB::table('audit_events')->where('event_type', 'authorization.consumed')->count())->toBe($iterations);
    fwrite(STDERR, sprintf("\nHUB-13 healthy: %d runs x %d processes, seeds %d..%d, outcomes %s\n",
        $iterations, CONTENDERS, $base, $base + $iterations - 1, json_encode($totals)));
});

it('never commits more than one, nor audits a success it did not commit, with injected failures', function (): void {
    $iterations = max(4, intdiv((int) (getenv('SIGNPORT_HUB13_ITERATIONS') ?: 200), 10));
    $workers = workers();
    $base = random_int(1, 1_000_000_000);
    $consumed = [0 => 0, 1 => 0];
    for ($run = 0; $run < $iterations; $run++) {
        $issued = Consumption::issued($this->domain);
        $seed = $base + $run;
        mt_srand($seed);
        // Every fourth run no contender can commit; otherwise each one may fail before or lose the reply after COMMIT.
        $faults = [];
        foreach (array_keys($workers) as $index) {
            $faults[$index] = match ($run % 4 === 0 ? 1 : mt_rand(0, 2)) {
                1 => ['consume:decided' => 'abort'],
                2 => ['consume:committed' => 'lost'],
                default => [],
            };
        }
        $outcomes = race($workers, $issued, $seed, $faults);

        [$rows, $events] = durable($issued);
        $context = "seed $seed, run $run: ".json_encode($outcomes);
        expect($rows)->toBeLessThanOrEqual(1, $context)->and($events)->toBe($rows, $context)->and($outcomes['ok'] ?? 0)->toBeLessThanOrEqual($rows, $context);
        if ($run % 4 === 0) {
            expect($rows)->toBe(0, $context);
        }
        $consumed[$rows]++;
    }
    fwrite(STDERR, sprintf("\nHUB-13 faulted: %d runs x %d processes, seeds %d..%d, runs with 0 / 1 consumption: %d / %d\n",
        $iterations, CONTENDERS, $base, $base + $iterations - 1, $consumed[0], $consumed[1]));
});

// AC-47, RS-08: the replay identity is the authenticated claims, so two valid signatures of them are one authorization.
it('commits one consumption when contenders present two valid signatures of the same claims', function (): void {
    $workers = workers();
    $base = random_int(1, 1_000_000_000);
    for ($run = 0; $run < 20; $run++) {
        $issued = Consumption::issued($this->domain);
        $other = $issued->with(Consumption::mirrored($issued->jws));
        expect($other->jws)->not->toBe($issued->jws);
        $seed = $base + $run;
        $outcomes = race($workers, $issued, $seed, [], [$issued->body(), $other->body()]);

        $context = "seed $seed, run $run: ".json_encode($outcomes);
        expect(durable($issued))->toBe([1, 1], $context)->and($outcomes['ok'] ?? 0)->toBe(1, $context)
            ->and(array_diff(array_keys($outcomes), ['ok', 'refused REPLAY consumed', 'refused SERVICE_UNAVAILABLE database']))->toBe([], $context);
    }
});
