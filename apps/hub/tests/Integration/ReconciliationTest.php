<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\DomainRefused;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Reconciliation\Reconciler;
use App\Domain\Signatures\SigningWorkflow;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Consumption;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Issuance;
use Tests\Support\TransportFixture;

/** A7b: the reconciliation catalogue (plan §15.4), one pass of `signport:reconcile`. PostgreSQL, scripted Engine. */
beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->a = Domain::tenant('reconcile');
    $this->engine = TransportFixture::fresh();
    Dispatch::point($this->engine->url());
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** A state reached by time or by another history: written with the guards lifted. */
function rcForce(string $table, string $sql, array $bindings = []): void
{
    DB::unprepared("ALTER TABLE $table DISABLE TRIGGER USER");
    DB::statement($sql, $bindings);
    DB::unprepared("ALTER TABLE $table ENABLE TRIGGER USER");
}

function rcPass(): array
{
    return app(Reconciler::class)->run();
}

function rcPreparation(string $attempt): string
{
    return (string) DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id');
}

/** @return list<string> "METHOD path" of everything the Engine saw, certificate inspections apart */
function rcSent(TransportFixture $engine): array
{
    return array_values(array_map(fn (array $r): string => $r['method'].' '.$r['path'],
        array_filter($engine->log(), fn (array $r): bool => $r['path'] !== '/v1/certificates/inspect')));
}

function rcDeleted(string $preparation): array
{
    return ['status' => 200, 'body' => (string) json_encode(['preparation_id' => $preparation, 'status' => 'cancelled'])];
}

/** An attempt whose only create was answered by a connection reset. */
function rcUncertain(Domain $domain, TransportFixture $engine): string
{
    [$attempt] = Dispatch::start($domain, $engine);
    Dispatch::script([['reset' => true, 'status' => 201]]);
    rcPass();

    return $attempt;
}

it('resumes an uncertain create with one send per pass, under the one key, until it binds', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['reset' => true, 'status' => 201], ['reset' => true, 'status' => 201],
        ['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);

    expect(rcPass())->toMatchArray(['creates' => 1, 'failed' => 0])
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown'])
        ->and(Dispatch::attemptStatus($attempt))->toBe('preparing');
    rcPass();
    rcPass();

    expect(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create unknown', '3 create created'])
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent')
        ->and(array_unique(array_map(fn (array $r): string => (string) json_encode(array_change_key_case($r['headers'])['idempotency-key']),
            Dispatch::creates($this->engine))))->toHaveCount(1);
});

it('expires an attempt still unresolved at the horizon and never sends again', function (): void {
    $attempt = rcUncertain($this->a, $this->engine);
    rcForce('engine_preparations', "UPDATE engine_preparations SET requested_expires_at = clock_timestamp() + interval '30 seconds' WHERE attempt_id = ?", [$attempt]);
    $sent = count(rcSent($this->engine));

    rcPass();
    rcPass();

    expect(Dispatch::attemptStatus($attempt))->toBe('expired')->and(Dispatch::requestState($attempt))->toBe('unresolved')
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('failure_code'))->toBe('engine_outcome_unknown')
        ->and(rcSent($this->engine))->toHaveCount($sent);
});

it('never dispatches a historical reservation and leaves its held attempt alone', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    // What restore recovery writes (§13.2): the reservation is historical, the attempt held.
    rcForce('engine_preparations', "UPDATE engine_preparations SET request_state = 'historical' WHERE attempt_id = ?", [$attempt]);
    rcForce('signing_attempts', "UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, expires_at = clock_timestamp() - interval '1 hour' WHERE id = ?", [$attempt]);

    expect(rcPass())->toMatchArray(['creates' => 0, 'attempts_overdue' => 0, 'held' => 1])
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required')
        ->and(rcSent($this->engine))->toBe([]);
});

it('expires what is past its deadline, holds a consumed attempt, and touches nothing else', function (): void {
    $past = function (string $attempt, string $table = 'signing_attempts'): void {
        $column = $table === 'signing_attempts' ? 'id' : 'attempt_id';
        rcForce($table, "UPDATE $table SET expires_at = clock_timestamp() - interval '1 second' WHERE $column = ?", [$attempt]);
    };
    $consent = Issuance::prepared($this->a);
    $issued = Consumption::issued($this->a);
    $signing = Consumption::issued($this->a);
    $signing->consume();
    $preparationGone = Issuance::consented($this->a);
    $consumedPreparationGone = Consumption::issued($this->a);
    $consumedPreparationGone->consume();
    $live = Issuance::consented($this->a);
    $held = Issuance::consented($this->a);
    rcForce('signing_attempts', "UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true WHERE id = ?", [$held]);
    foreach ([$consent, $issued->attempt, $signing->attempt, $held] as $attempt) {
        $past($attempt);
    }
    $past($preparationGone, 'engine_preparations');
    $past($consumedPreparationGone->attempt, 'engine_preparations');

    expect(rcPass())->toMatchArray(['attempts_overdue' => 4, 'failed' => 0])
        ->and(array_map(Dispatch::attemptStatus(...), [$consent, $issued->attempt, $signing->attempt, $preparationGone]))
        ->toBe(['expired', 'expired', 'reconciliation_required', 'expired'])
        ->and(DB::table('signing_attempts')->where('id', $signing->attempt)->value('failure_code'))->toBe('result_deadline')
        ->and(Dispatch::attemptStatus($consumedPreparationGone->attempt))->toBe('signing')
        ->and(Dispatch::attemptStatus($live))->toBe('awaiting_signature')
        ->and(Dispatch::attemptStatus($held))->toBe('reconciliation_required')
        ->and(DB::table('signing_attempts')->where('id', $preparationGone)->value('failure_code'))->toBe('preparation_expired')
        ->and(DB::table('signing_attempts')->where('id', $consent)->value('failure_code'))->toBe('attempt_expired')
        // An authorization that was still issued ends; a consumed one is history and is never touched.
        ->and(DB::table('local_authorizations')->where('id', $issued->authorization)->value('status'))->not->toBe('issued')
        ->and(DB::table('local_authorizations')->where('id', $signing->authorization)->value('status'))->toBe('consumed')
        ->and(Domain::events($consent))->toContain('attempt.expired')
        ->and(rcPass())->toMatchArray(['attempts_overdue' => 0]);
});

it('expires a preparing attempt whose late binding was for cleanup only', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $preparation = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $preparation, ['status' => 'completing'])]]);
    $this->engine->script('DELETE', "/v1/pdf/preparations/$preparation", [rcDeleted($preparation)]);

    rcPass();
    expect(Dispatch::requestState($attempt))->toBe('bound_for_cleanup')->and(Dispatch::attemptStatus($attempt))->toBe('preparing');
    rcForce('signing_attempts', "UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$attempt]);
    rcPass();

    expect(Dispatch::attemptStatus($attempt))->toBe('expired');
});

it('deletes the preparation of a cancelled attempt once', function (): void {
    $attempt = Issuance::consented($this->a);
    $preparation = rcPreparation($attempt);
    $this->engine->script('DELETE', "/v1/pdf/preparations/$preparation", [rcDeleted($preparation)]);
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);

    expect(rcPass())->toMatchArray(['deletes' => 1, 'observations' => 0])->and(rcPass())->toMatchArray(['deletes' => 0])
        ->and(rcSent($this->engine))->toBe(["DELETE /v1/pdf/preparations/$preparation"])
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('engine_cancel_confirmed_at'))->not->toBeNull();
});

it('does not ask again for a cancellation the Engine refused', function (): void {
    $attempt = Issuance::consented($this->a);
    $preparation = rcPreparation($attempt);
    $this->engine->script('DELETE', "/v1/pdf/preparations/$preparation",
        [['status' => 409, 'body' => Dispatch::error('CONFLICT')]]);
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);

    rcPass();
    rcPass();

    expect(rcSent($this->engine))->toBe(["DELETE /v1/pdf/preparations/$preparation"]);
});

it('learns the preparation of an attempt cancelled during an uncertain create and deletes it in the same pass', function (): void {
    $attempt = rcUncertain($this->a, $this->engine);
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);
    $preparation = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $preparation)]]);
    $this->engine->script('DELETE', "/v1/pdf/preparations/$preparation", [rcDeleted($preparation)]);

    expect(rcPass())->toMatchArray(['creates' => 1, 'deletes' => 1])
        ->and(Dispatch::attemptStatus($attempt))->toBe('cancelled')
        ->and(Dispatch::requestState($attempt))->toBe('bound_for_cleanup');
});

it('observes every live binding and holds an attempt whose preparation regressed or vanished', function (): void {
    $regressed = Issuance::consented($this->a);
    $vanished = Issuance::consented($this->a);
    $healthy = Issuance::consented($this->a);
    Issuance::answer($regressed, ['status' => 'completing']);
    rcPass();
    Issuance::answer($regressed, ['status' => 'prepared']);
    $gone = rcPreparation($vanished);
    $this->engine->script('GET', "/v1/pdf/preparations/$gone", array_fill(0, 3, ['status' => 404, 'body' => Dispatch::error('NOT_FOUND')]));

    $second = rcPass();

    expect(Dispatch::attemptStatus($vanished))->toBe('reconciliation_required')
        ->and(DB::table('engine_integrity_incidents')->where('kind', 'state_regression')->where('scope', 'global')->count())->toBe(1)
        ->and($second['open_incidents'])->toBeGreaterThanOrEqual(1);
    // A regression is global: the next pass materializes the hold on what was healthy, and nothing is revived by it.
    $third = rcPass();
    expect(Dispatch::attemptStatus($healthy))->toBe('reconciliation_required')
        ->and($third)->toMatchArray(['held' => 3, 'observations' => 0, 'failed' => 0]);
});

it('keeps observing a consumed attempt and never touches its authorization', function (): void {
    $signing = Consumption::issued($this->a);
    $signing->consume();
    $before = (array) DB::table('local_authorizations')->where('id', $signing->authorization)->first();

    expect(rcPass())->toMatchArray(['observations' => 1, 'failed' => 0])
        ->and(Dispatch::attemptStatus($signing->attempt))->toBe('signing')
        ->and((array) DB::table('local_authorizations')->where('id', $signing->authorization)->first())->toBe($before);
});

it('sends nothing twice while another pass holds the claim', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);
    $environment = ['ENGINE_BASE_URL' => $this->engine->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN];
    $paused = $this->hub->child($environment, base_path('tests/Support/checkpoint-child.php'), 'pause', 'engine.after_claim', 'signport:reconcile');
    expect($paused->line())->toBe('reached');

    expect(rcPass())->toMatchArray(['failed' => 0])->and(Dispatch::creates($this->engine))->toBe([]);
    $paused->send('');

    expect($paused->wait())->toBe(0)
        ->and(Dispatch::creates($this->engine))->toHaveCount(1)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create created'])
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent');
});

/** A reconciliation pass in its own process, stopped by an attempt row that this session holds. */
function rcBlockedPass(string $attempt): Child
{
    DB::beginTransaction();
    DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR UPDATE', [$attempt]);
    $environment = ['ENGINE_BASE_URL' => test()->engine->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN, 'PGAPPNAME' => 'reconciler'];
    $pass = test()->hub->child($environment, base_path('artisan'), 'signport:reconcile');
    for ($i = 0; $i < 600; $i++) {
        DB::select('SELECT pg_stat_clear_snapshot()');
        if (DB::scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'reconciler' AND wait_event_type = 'Lock'") > 0) {
            return $pass;
        }
        usleep(5_000);
    }
    throw new RuntimeException('the pass does not wait for a lock');
}

it('waits for a decision on the attempt and then acts on what that decision left', function (): void {
    $attempt = Issuance::consented($this->a);
    rcForce('signing_attempts', "UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$attempt]);
    $pass = rcBlockedPass($attempt);
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);
    DB::commit();

    expect($pass->wait())->toBe(0)->and(Dispatch::attemptStatus($attempt))->toBe('cancelled');
});

it('changes nothing when it cannot take the attempt lock in time', function (): void {
    $attempt = Issuance::consented($this->a);
    rcForce('signing_attempts', "UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$attempt]);
    $pass = rcBlockedPass($attempt);
    $output = $pass->output();
    DB::rollBack();

    expect($output)->toContain('failed: 1')->and($pass->wait())->toBe(1)
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_signature')
        ->and(rcPass())->toMatchArray(['attempts_overdue' => 1, 'failed' => 0])
        ->and(Dispatch::attemptStatus($attempt))->toBe('expired');
});

it('records an unavailable Engine as no incident and changes nothing', function (): void {
    $attempt = Issuance::consented($this->a);
    Issuance::answer($attempt, status: 503);

    expect(rcPass())->toMatchArray(['observations' => 1, 'failed' => 0, 'open_incidents' => 0])
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_signature')
        ->and(DB::table('engine_observations')->where('attempt_id', $attempt)->value('outcome'))->toBe('unavailable');
});

it('counts a failing item and goes on with the others', function (): void {
    [$first] = Dispatch::start($this->a, $this->engine);
    [$second] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['reset' => true, 'status' => 201]]);
    app()->instance(Checkpoints::class, new class implements Checkpoints
    {
        private bool $failed = false;

        public function reached(string $point): void
        {
            if ($point === 'engine.after_claim' && ! $this->failed) {
                $this->failed = true;
                throw new RuntimeException('synthetic');
            }
        }
    });

    expect(Artisan::call('signport:reconcile'))->toBe(1)
        ->and(Artisan::output())->toContain('failed: 1')->toContain('creates: 1')
        ->and(Dispatch::creates($this->engine))->toHaveCount(1);
});

it('lets the operator close a held attempt as failed, keeping the hold and asking for its cleanup', function (): void {
    $attempt = Issuance::consented($this->a);
    $preparation = rcPreparation($attempt);

    expect(Artisan::call('signport:reconcile', ['--close' => $attempt]))->toBe(1)
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_signature');
    rcForce('signing_attempts', "UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true WHERE id = ?", [$attempt]);
    $this->engine->script('DELETE', "/v1/pdf/preparations/$preparation", [rcDeleted($preparation)]);

    expect(Artisan::call('signport:reconcile', ['--close' => $attempt]))->toBe(0)
        ->and((array) DB::table('signing_attempts')->where('id', $attempt)->first(['status', 'integrity_hold', 'failure_code']))
        ->toBe(['status' => 'failed', 'integrity_hold' => true, 'failure_code' => 'operator_reconciliation'])
        ->and(DB::table('audit_events')->where('target_id', $attempt)->where('event_type', 'attempt.failed')->value('actor_type'))->toBe('operator')
        ->and(rcPass())->toMatchArray(['deletes' => 1])
        ->and(Artisan::call('signport:reconcile', ['--close' => $attempt]))->toBe(1)
        ->and(Artisan::call('signport:reconcile', ['--close' => 'not-an-id']))->toBe(1)
        ->and(Artisan::call('signport:reconcile', ['--close' => Dispatch::newId()]))->toBe(1);
});

it('removes the request material of long-ended attempts only', function (): void {
    $old = Issuance::consented($this->a);
    $recent = Issuance::consented($this->a);
    $heldOld = Issuance::consented($this->a);
    // Held past its deadline and closed only now: it became terminal today.
    $closedNow = Issuance::consented($this->a);
    rcForce('signing_attempts', "UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, expires_at = clock_timestamp() - interval '40 days' WHERE id = ?", [$closedNow]);
    app(Reconciler::class)->close($closedNow);
    rcForce('engine_preparations', "UPDATE engine_preparations SET expires_at = clock_timestamp() - interval '1 second' WHERE attempt_id = ?", [$closedNow]);
    foreach ([$old, $recent] as $attempt) {
        app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);
        rcForce('engine_preparations', "UPDATE engine_preparations SET expires_at = clock_timestamp() - interval '1 second' WHERE attempt_id = ?", [$attempt]);
    }
    rcForce('audit_events', "UPDATE audit_events SET occurred_at = clock_timestamp() - interval '31 days' WHERE target_id = ?", [$old]);
    rcForce('signing_attempts', "UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '31 days' WHERE id IN (?, ?)", [$old, $heldOld]);
    rcForce('signing_attempts', "UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '29 days' WHERE id = ?", [$recent]);
    rcForce('signing_attempts', "UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true WHERE id = ?", [$heldOld]);

    expect(rcPass())->toMatchArray(['material_removed' => 1, 'failed' => 0])
        ->and(DB::table('engine_preparations')->whereNull('request_material_enc')->pluck('attempt_id')->all())->toBe([$old]);
});

it('sends one delete per pass while the Engine cannot answer', function (): void {
    $attempt = Issuance::consented($this->a);
    $preparation = rcPreparation($attempt);
    $this->engine->script('DELETE', "/v1/pdf/preparations/$preparation",
        [['status' => 503, 'body' => Dispatch::error('SERVICE_UNAVAILABLE', true)], rcDeleted($preparation)]);
    app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $attempt);

    expect(rcPass())->toMatchArray(['deletes' => 0, 'failed' => 0])
        ->and(rcSent($this->engine))->toHaveCount(1)
        ->and(rcPass())->toMatchArray(['deletes' => 1])
        ->and(rcSent($this->engine))->toHaveCount(2);
});

it('is not starved by reservations that can never be dispatched', function (): void {
    // More than a batch of them, all older than the one that can still be sent.
    for ($i = 0; $i < 101; $i++) {
        $abandoned = $this->a->attempt();
        $this->a->reserve($abandoned);
        app(SigningWorkflow::class)->cancelAttempt($this->a->actor(), $abandoned);
    }
    [$eligible] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($eligible, Dispatch::newId())]]);

    expect(rcPass())->toMatchArray(['creates' => 1, 'failed' => 0])
        ->and(Dispatch::attemptStatus($eligible))->toBe('awaiting_consent')
        ->and(Dispatch::creates($this->engine))->toHaveCount(1);
});

it('does nothing while the installation recovers or without a usable mode', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::point('https://127.0.0.1:1');
    config()->set('signport.operating_mode', 'prealpha');
    expect(fn () => rcPass())->toThrow(DomainRefused::class, 'usable operating mode');

    config()->set('signport.operating_mode', 'testing');
    Dispatch::point($this->engine->url());
    rcForce('installation', "UPDATE installation SET service_state = 'recovering', recovery_id = gen_random_uuid()");
    expect(fn () => rcPass())->toThrow(DomainRefused::class, 'recovering')
        ->and(Artisan::call('signport:reconcile'))->toBe(1)
        ->and(Dispatch::dispatches($attempt))->toBe([]);
});
