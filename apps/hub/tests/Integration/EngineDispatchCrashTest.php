<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Engine\CreateEnd;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\TransportFixture;

/**
 * A4b: real processes. A worker is killed (SIGKILL) or paused at a named point of the dispatch protocol, and others race
 * it, against a real PostgreSQL and a scripted Engine. What must hold: a durable claim precedes every send, uncertainty is
 * never erased, one idempotency key and one bound preparation, and a worker that wakes late does not revive its claim.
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

function ecChild(string $action, string $attempt, ?string $mode = null, ?string $point = null): Child
{
    $arguments = [base_path('tests/Support/engine-child.php'), $action, test()->a->tenant, $attempt];
    if ($mode !== null) {
        array_push($arguments, $mode, (string) $point);
    }

    return test()->hub->child([
        'ENGINE_BASE_URL' => TransportFixture::get()->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN,
        'CHILD_USER' => test()->a->user, 'CHILD_CERT' => Dispatch::certificate(), 'CHILD_CHAIN' => json_encode([Dispatch::certificate()]),
        'CHILD_ORIGIN' => Hub::ORIGIN,
    ], ...$arguments);
}

function ecPending(string $attempt): ?string
{
    $deadline = microtime(true) + 20;
    while (microtime(true) < $deadline) {
        $id = DB::selectOne("SELECT id FROM engine_dispatches WHERE attempt_id = ? AND outcome = 'pending'", [$attempt])?->id;
        if ($id !== null) {
            return $id;
        }
        usleep(50_000);
    }

    return null;
}

it('keeps the reservation when the process dies right after Tx1, and sends nothing', function (): void {
    $request = $this->a->request();
    $this->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    $child = ecChild('start', $request, 'kill', 'engine.after_reserve');

    expect($child->wait())->toBe(137);

    $attempt = (string) DB::table('signing_attempts')->value('id');
    expect(Dispatch::attemptStatus($attempt))->toBe('preparing')->and(Dispatch::requestState($attempt))->toBe('reserved')
        ->and(DB::table('engine_dispatches')->count())->toBe(0)->and(Dispatch::creates($this->engine))->toBe([]);
    // The reservation is enough to continue: the same key, the same bytes.
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);
    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound);
});

it('treats a claim without a send as unknown and then recovers with the same key', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $child = ecChild('create', $attempt, 'kill', 'engine.after_claim');

    expect($child->wait())->toBe(137)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create pending'])->and(Dispatch::creates($this->engine))->toBe([]);
    // While the claim is live nobody else sends: one waits.
    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::NotDispatched);
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create created'])
        ->and(Dispatch::creates($this->engine))->toHaveCount(1);
});

it('recovers a send whose classification was lost: the same key replays the same preparation', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $preparation = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $preparation)], ['status' => 201, 'body' => Dispatch::created($attempt, $preparation)]]);
    $child = ecChild('create', $attempt, 'kill', 'engine.after_send');

    expect($child->wait())->toBe(137)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create pending'])->and(Dispatch::creates($this->engine))->toHaveCount(1)
        ->and(Dispatch::requestState($attempt))->toBe('reserved');
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound)
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create created'])
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->toBe($preparation);
    $keys = array_unique(array_map(fn (array $r): string => $r['headers']['idempotency-key'][0], Dispatch::creates($this->engine)));
    expect($keys)->toHaveCount(1)->and(Dispatch::creates($this->engine))->toHaveCount(2);
});

it('rolls Tx2 back when the process dies inside it, and binds on the next run', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $preparation = Dispatch::newId();
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $preparation)], ['status' => 201, 'body' => Dispatch::created($attempt, $preparation)]]);
    $child = ecChild('create', $attempt, 'kill', 'engine.in_bind');

    expect($child->wait())->toBe(137)
        ->and(Dispatch::requestState($attempt))->toBe('reserved')->and(Dispatch::attemptStatus($attempt))->toBe('preparing')
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create created']);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound)
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->toBe($preparation)
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent');
});

it('lets one of two racing workers send and the other wait, never two pending', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId()), 'delay_head' => 3]]);
    $first = ecChild('create', $attempt);
    expect(ecPending($attempt))->not->toBeNull();

    $second = ecChild('create', $attempt);

    expect($second->line())->toBe('end not_dispatched')
        ->and(DB::table('engine_dispatches')->where('outcome', 'pending')->count())->toBe(1)
        ->and($first->line())->toBe('end bound')
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create created'])->and(Dispatch::creates($this->engine))->toHaveCount(1);
});

it('refuses the send of a worker that wakes after its claim was reclassified', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $paused = ecChild('create', $attempt, 'pause', 'engine.after_claim');
    expect($paused->line())->toBe('reached');
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound);
    $paused->send('go');

    expect($paused->line())->toBe('end superseded')
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create created'])
        ->and(Dispatch::creates($this->engine))->toHaveCount(1);
});

it('does not revive a claim when the late send happened after all, and binds at most one preparation', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $preparation = Dispatch::newId();
    $paused = ecChild('create', $attempt, 'pause', 'engine.before_send');
    expect($paused->line())->toBe('reached');
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));
    $body = Dispatch::created($attempt, $preparation);
    Dispatch::script([['status' => 201, 'body' => $body], ['status' => 201, 'body' => $body]]);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound);
    $paused->send('go');

    // The first worker sends although its claim is now unknown; the answer is the same preparation: nothing changes.
    expect($paused->line())->toBe('end already_bound')
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create created'])
        ->and(Dispatch::creates($this->engine))->toHaveCount(2)
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->toBe($preparation)
        ->and(Dispatch::attemptStatus($attempt))->toBe('awaiting_consent')
        ->and(DB::table('engine_integrity_incidents')->count())->toBe(0);
});

it('never binds two preparations when an overlapping send answers with another id', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $first = Dispatch::newId();
    $paused = ecChild('create', $attempt, 'pause', 'engine.before_send');
    expect($paused->line())->toBe('reached');
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, $first)], ['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);

    expect(Dispatch::dispatcher()->create($this->a->tenant, $attempt))->toBe(CreateEnd::Bound);
    $paused->send('go');

    expect($paused->line())->toBe('end reconciliation_required')
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->toBe($first)
        ->and(Dispatch::attemptStatus($attempt))->toBe('reconciliation_required')
        ->and(DB::table('engine_integrity_incidents')->pluck('kind')->all())->toBe(['second_preparation']);
});

it('refuses the send of a worker whose claim was reclassified while the attempt is still eligible', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $first = ecChild('create', $attempt, 'pause', 'engine.after_claim');
    expect($first->line())->toBe('reached');
    Dispatch::age((string) DB::table('engine_dispatches')->value('id'));
    $second = ecChild('create', $attempt, 'pause', 'engine.before_send'); // claims anew and waits: nothing is bound yet
    expect($second->line())->toBe('reached');
    Dispatch::script([['status' => 201, 'body' => Dispatch::created($attempt, Dispatch::newId())]]);

    $first->send('go');

    expect($first->line())->toBe('end superseded')->and(Dispatch::creates($this->engine))->toBe([])
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown', '2 create pending']);
    $second->send('go');
    expect($second->line())->toBe('end bound')->and(Dispatch::creates($this->engine))->toHaveCount(1);
});

it('does not send when the horizon passes between the claim and the send', function (): void {
    [$attempt] = Dispatch::start($this->a, $this->engine);
    $paused = ecChild('create', $attempt, 'pause', 'engine.after_claim');
    expect($paused->line())->toBe('reached');
    DB::unprepared("ALTER TABLE engine_preparations DISABLE TRIGGER USER; UPDATE engine_preparations SET requested_expires_at = clock_timestamp() + interval '30 seconds'; ALTER TABLE engine_preparations ENABLE TRIGGER USER");

    $paused->send('go');

    expect($paused->line())->toBe('end superseded')->and(Dispatch::creates($this->engine))->toBe([])
        ->and(Dispatch::dispatches($attempt))->toBe(['1 create unknown']);
});
