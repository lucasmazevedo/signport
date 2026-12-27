<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Installation\OperatingMode;
use App\Domain\Refusal;
use App\Domain\Signatures\SelectionBinding;
use App\Domain\Signatures\SelectionInvalidation;
use App\Domain\Signatures\SelectionInvalidationReason;
use App\Domain\Signatures\SelectionLedger;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Child;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Postgres;
use Tests\Support\TransportFixture;

// Revocation, audit and invalidation of the selection (P3-D5): the kid it was issued under, what stops it, what is
// recorded and how an accepted one is withdrawn. Certificates and receipts are synthetic.

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
    $this->request = $this->a->request();
});

afterEach(function (): void {
    unset($this->other);
    $this->hub->destroy();
});

/** The ledger of the browser selection: it signs with, and checks, the keys of the installation. */
function srvLedger(bool $keyed = true): SelectionLedger
{
    return new SelectionLedger(DB::connection(), app(InstallationIdentity::class), app(OperatingMode::class), app(TenantContext::class),
        'https://console.example.test', app(AuditRecorder::class), $keyed ? app(SigningKeyring::class) : null);
}

function srvIssue(Domain $domain, string $request): string
{
    return srvLedger()->issue($domain->user, $request, static fn (SelectionBinding $binding): string => $binding->jti);
}

function srvBind(SelectionBinding $binding, string $der = "\x30\x03\x02\x01\x01"): bool
{
    return DB::table('selection_receipts')->insert([
        'jti' => $binding->jti, 'tenant_id' => $binding->tenantId, 'signing_request_id' => $binding->requestId,
        'certificate_sha256' => hash('sha256', $der),
    ]);
}

function srvAccept(Domain $domain, string $request, string $jti, bool $keyed = true): void
{
    srvLedger($keyed)->accept($domain->user, $request, $jti, srvBind(...));
}

function srvPreflight(Domain $domain, string $request, string $jti): void
{
    srvLedger()->preflight($domain->user, $request, $jti);
}

function srvRefusal(Closure $action): ?Refusal
{
    try {
        $action();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

/** @return list<array{string, string, string|null}> event, result and reason of a request's selection events */
function srvEvents(string $request): array
{
    return array_map(static fn (object $row): array => [$row->event_type, $row->result, $row->reason], DB::select(
        "SELECT event_type, result, details->>'reason' AS reason FROM audit_events WHERE target_id = ? AND event_type LIKE 'selection.%' ORDER BY id",
        [$request],
    ));
}

function srvStatus(string $jti): string
{
    return (string) DB::table('selection_authorizations')->where('jti', $jti)->value('status');
}

function srvRevokeKey(string $kid): void
{
    Hub::must('signport:keys:revoke', ['kid' => $kid, '--reason' => 'compromise', '--force' => true]);
}

function srvRotate(): string
{
    $next = Hub::generate();
    Hub::must('signport:keys:rotate', ['kid' => $next]);

    return $next;
}

function srvStarts(Domain $domain, string $request): ?Refusal
{
    $engine = TransportFixture::fresh();
    Dispatch::point($engine->url());

    return srvRefusal(fn () => Dispatch::start($domain, $engine, $request));
}

function srvInvalidate(string $request): int
{
    return app(SelectionInvalidation::class)->invalidate($request, SelectionInvalidationReason::Security);
}

it('keeps the kid of the signing key on the selection and on its receipt', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    $key = DB::table('authorization_signing_keys')->where('kid', $this->kid)->value('id');

    expect((array) DB::table('selection_authorizations')->first(['signing_key_id', 'kid']))->toBe(['signing_key_id' => $key, 'kid' => $this->kid])
        ->and(DB::table('selection_receipts')->value('kid'))->toBe($this->kid);
});

it('refuses a pending selection whose key is no longer trusted', function (Closure $damage): void {
    $jti = srvIssue($this->a, $this->request);
    $damage($this);

    expect(srvRefusal(fn () => srvPreflight($this->a, $this->request, $jti)))->toBe(Refusal::Conflict)
        ->and(srvRefusal(fn () => srvAccept($this->a, $this->request, $jti)))->toBe(Refusal::Conflict)
        ->and(srvStatus($jti))->toBe('pending')
        ->and(DB::table('selection_receipts')->count())->toBe(0)
        ->and(srvEvents($this->request))->toBe([
            ['selection.issued', 'success', null],
            ['selection.receipt_refused', 'refused', 'key_untrusted'],
            ['selection.receipt_refused', 'refused', 'key_untrusted'],
        ]);
})->with([
    'revoked' => [fn ($test) => srvRevokeKey($test->kid)],
    'tombstoned before the database says so' => [fn ($test) => Hub::files()->writeTombstone($test->kid,
        (string) DB::table('authorization_signing_keys')->where('kid', $test->kid)->value('jwk_thumbprint'), 'compromise')],
    'superseded and past its verification window' => [function ($test): void {
        srvRotate();
        Hub::endVerification($test->kid);
    }],
    'retired' => [function ($test): void {
        srvRotate();
        Hub::endVerification($test->kid);
        Hub::must('signport:keys:retire');
    }],
]);

it('still accepts while a superseded key may verify, as consumption does', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvRotate();
    srvPreflight($this->a, $this->request, $jti);
    srvAccept($this->a, $this->request, $jti);

    expect(srvStatus($jti))->toBe('accepted');
});

it('never crosses the selections of a registered key and of the laboratory', function (): void {
    $signed = srvIssue($this->a, $this->request);
    $other = $this->a->request();
    $unregistered = srvLedger(false)->issue($this->a->user, $other, static fn (SelectionBinding $binding): string => $binding->jti);

    expect(srvRefusal(fn () => srvAccept($this->a, $this->request, $signed, false)))->toBe(Refusal::Conflict)
        ->and(srvRefusal(fn () => srvAccept($this->a, $other, $unregistered)))->toBe(Refusal::Conflict)
        ->and(srvStatus($signed))->toBe('pending')->and(srvStatus($unregistered))->toBe('pending');
});

it('records the life of a selection, with identifiers only', function (): void {
    $first = srvIssue($this->a, $this->request);
    $second = srvIssue($this->a, $this->request);
    srvRefusal(fn () => srvAccept($this->a, $this->request, $first));
    srvRefusal(fn () => srvAccept($this->a, $this->request, (string) Str::uuid7()));
    srvAccept($this->a, $this->request, $second);
    srvRefusal(fn () => srvAccept($this->a, $this->request, $second));
    srvInvalidate($this->request);
    srvRefusal(fn () => srvAccept($this->a, $this->request, $second));

    expect(srvEvents($this->request))->toBe([
        ['selection.issued', 'success', null],
        ['selection.superseded', 'success', null],
        ['selection.issued', 'success', null],
        ['selection.receipt_refused', 'refused', 'superseded'],
        ['selection.receipt_refused', 'refused', 'unknown_jti'],
        ['selection.accepted', 'success', null],
        ['selection.receipt_refused', 'refused', 'already_used'],
        ['selection.invalidated', 'success', 'security'],
        ['selection.receipt_refused', 'refused', 'revoked'],
    ]);
    $rows = DB::table('audit_events')->where('event_type', 'like', 'selection.%')->get();
    expect($rows->pluck('tenant_id')->unique()->all())->toBe([$this->a->tenant])
        ->and($rows->pluck('target_type')->unique()->all())->toBe(['signing_request'])
        ->and(DB::table('audit_events')->whereRaw('details::text LIKE ?', ['%'.hash('sha256', "\x30\x03\x02\x01\x01").'%'])->count())->toBe(0);
    $accepted = json_decode($rows->firstWhere('event_type', 'selection.accepted')->details, true);
    ksort($accepted);
    expect($accepted)->toBe(['jti' => $second, 'kid' => $this->kid])
        ->and($rows->firstWhere('event_type', 'selection.accepted')->actor_id)->toBe($this->a->user)
        ->and($rows->firstWhere('event_type', 'selection.invalidated')->actor_type)->toBe('operator')
        ->and(json_decode($rows->firstWhere('event_type', 'selection.superseded')->details, true)['jti'])->toBe($first);
});

it('records no refusal for someone who is not the signer', function (): void {
    $jti = srvIssue($this->a, $this->request);

    expect(srvRefusal(fn () => srvAccept($this->b, $this->request, $jti)))->toBe(Refusal::NotFound)
        ->and(srvEvents($this->request))->toBe([['selection.issued', 'success', null]]);
});

it('keeps neither a selection nor its event when the step fails', function (): void {
    expect(fn () => srvLedger()->issue($this->a->user, $this->request, static fn () => throw new RuntimeException('synthetic')))
        ->toThrow(RuntimeException::class)
        ->and(srvEvents($this->request))->toBe([]);
    $jti = srvIssue($this->a, $this->request);
    expect(srvRefusal(fn () => srvLedger()->accept($this->a->user, $this->request, $jti, static fn (): bool => false)))->toBe(Refusal::Conflict)
        ->and(srvEvents($this->request))->toBe([['selection.issued', 'success', null]]);
});

it('starts an attempt under a superseded key, and none under a retired or revoked one', function (): void {
    $requests = [$this->request, $this->a->request(), $this->a->request()];
    foreach ($requests as $request) {
        srvAccept($this->a, $request, srvIssue($this->a, $request));
    }
    [$superseded, $retired, $revoked] = $requests;

    srvRotate();
    expect(srvStarts($this->a, $superseded))->toBeNull();

    Hub::endVerification($this->kid);
    Hub::must('signport:keys:retire');
    expect(srvStarts($this->a, $retired))->toBe(Refusal::Conflict)
        ->and(srvEvents($retired))->toContain(['selection.use_refused', 'refused', 'key_untrusted']);

    // A revocation recorded by the database alone, with no tombstone.
    DB::unprepared('ALTER TABLE authorization_signing_keys DISABLE TRIGGER USER');
    DB::update("UPDATE authorization_signing_keys SET status = 'revoked', revoked_at = clock_timestamp(), revocation_reason = 'compromise', retired_at = NULL WHERE kid = ?", [$this->kid]);
    DB::unprepared('ALTER TABLE authorization_signing_keys ENABLE TRIGGER USER');
    expect(srvStarts($this->a, $revoked))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_attempts')->whereIn('signing_request_id', [$retired, $revoked])->count())->toBe(0);
});

it('records why a selection did not let an attempt start', function (Closure $arrange, string $reason): void {
    $jti = srvIssue($this->a, $this->request);
    $arrange($this, $jti);

    expect(srvStarts($this->a, $this->request))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_attempts')->count())->toBe(0);
    $row = DB::table('audit_events')->where('event_type', 'selection.use_refused')->sole();
    $details = json_decode($row->details, true);
    ksort($details);
    expect([$row->result, $row->tenant_id, $row->actor_id, $row->target_id])->toBe(['refused', $this->a->tenant, $this->a->user, $this->request])
        ->and($details)->toBe(['jti' => $jti, 'kid' => $this->kid, 'reason' => $reason]);
})->with([
    'still pending' => [function (): void {}, 'not_accepted'],
    'invalidated' => [function ($test, string $jti): void {
        srvAccept($test->a, $test->request, $jti);
        srvInvalidate($test->request);
    }, 'invalidated'],
    'another certificate' => [function ($test, string $jti): void {
        srvLedger()->accept($test->a->user, $test->request, $jti, static fn (SelectionBinding $binding): bool => srvBind($binding, 'another'));
    }, 'selection_mismatch'],
    'a revoked key' => [function ($test, string $jti): void {
        srvAccept($test->a, $test->request, $jti);
        srvRevokeKey($test->kid);
        // The revocation withdraws the selection, so the record says that and no longer only that the key failed.
    }, 'invalidated'],
]);

it('starts nothing once the key of the accepted selection is revoked or tombstoned', function (bool $command): void {
    srvAccept($this->a, $this->request, srvIssue($this->a, $this->request));
    $command ? srvRevokeKey($this->kid) : Hub::files()->writeTombstone($this->kid,
        (string) DB::table('authorization_signing_keys')->where('kid', $this->kid)->value('jwk_thumbprint'), 'compromise');

    expect(srvStarts($this->a, $this->request))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_attempts')->count())->toBe(0);
})->with([true, false]);

it('lets a selection without a registered key start an attempt in the laboratory only', function (string $mode, ?Refusal $expected): void {
    $jti = srvLedger(false)->issue($this->a->user, $this->request, static fn (SelectionBinding $binding): string => $binding->jti);
    srvAccept($this->a, $this->request, $jti, false);
    if ($mode !== 'testing') {
        DB::unprepared('ALTER TABLE installation DISABLE TRIGGER USER');
        DB::table('installation')->update(['environment' => $mode]);
        DB::unprepared('ALTER TABLE installation ENABLE TRIGGER USER');
        config()->set('signport.operating_mode', $mode);
    }

    expect(srvStarts($this->a, $this->request))->toBe($expected);
})->with([['testing', null], ['development', Refusal::Conflict]]);

it('invalidates an accepted selection, keeps its history and allows another', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    $theirs = $this->b->request();
    $kept = srvIssue($this->b, $theirs);
    $sibling = srvIssue($this->a, $this->a->request());

    expect(srvInvalidate($this->request))->toBe(1)
        ->and(srvInvalidate($this->request))->toBe(0)
        ->and(srvLedger()->accepted($this->a->user, $this->request))->toBeFalse()
        ->and(srvStarts($this->a, $this->request))->toBe(Refusal::Conflict)
        ->and(srvStatus($kept))->toBe('pending')->and(srvStatus($sibling))->toBe('pending')
        ->and(DB::table('audit_events')->where('event_type', 'selection.invalidated')->count())->toBe(1);
    $row = DB::table('selection_authorizations')->where('jti', $jti)->first();
    expect($row->status)->toBe('revoked')->and($row->revocation_reason)->toBe('security')
        ->and($row->revoked_at)->not->toBeNull()->and($row->settled_at)->not->toBeNull();

    $next = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $next);
    expect(DB::table('selection_receipts')->where('signing_request_id', $this->request)->count())->toBe(2)
        ->and(srvStarts($this->a, $this->request))->toBeNull();
});

it('invalidates a pending selection too', function (): void {
    $jti = srvIssue($this->a, $this->request);

    expect(srvInvalidate($this->request))->toBe(1)
        ->and(srvRefusal(fn () => srvAccept($this->a, $this->request, $jti)))->toBe(Refusal::Conflict)
        ->and(srvStatus($jti))->toBe('revoked');
});

it('invalidates nothing under a running attempt or of an unknown request', function (): void {
    srvAccept($this->a, $this->request, srvIssue($this->a, $this->request));
    expect(srvStarts($this->a, $this->request))->toBeNull()
        ->and(srvRefusal(fn () => srvInvalidate($this->request)))->toBe(Refusal::Conflict)
        ->and(srvRefusal(fn () => srvInvalidate((string) Str::uuid7())))->toBe(Refusal::NotFound)
        ->and(srvRefusal(fn () => srvInvalidate('x')))->toBe(Refusal::NotFound)
        ->and(DB::table('selection_authorizations')->value('status'))->toBe('accepted');
});

it('withdraws a named selection only while it is the live one', function (): void {
    $first = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $first);
    $invalidate = fn (string $jti): int => app(SelectionInvalidation::class)->invalidate($this->request, SelectionInvalidationReason::Operator, $jti);

    expect(srvRefusal(fn () => $invalidate((string) Str::uuid7())))->toBe(Refusal::Conflict)
        ->and(srvRefusal(fn () => $invalidate('x')))->toBe(Refusal::NotFound)
        ->and(srvStatus($first))->toBe('accepted')
        ->and($invalidate($first))->toBe(1)
        ->and($invalidate($first))->toBe(0)
        ->and(srvRefusal(fn () => $invalidate((string) Str::uuid7())))->toBe(Refusal::Conflict);

    $second = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $second);
    $run = fn (string $jti) => Artisan::call('signport:selection:invalidate', ['request' => $this->request, '--jti' => $jti, '--force' => true]);

    expect(srvRefusal(fn () => $invalidate($first)))->toBe(Refusal::Conflict)
        ->and($run($first))->toBe(1)
        ->and($run(''))->toBe(1)
        ->and(srvStatus($second))->toBe('accepted')
        ->and($run($second))->toBe(0)
        ->and(srvStatus($second))->toBe('revoked');
});

it('is an operator command with a closed list of reasons', function (): void {
    srvAccept($this->a, $this->request, srvIssue($this->a, $this->request));
    $run = fn (array $arguments) => Artisan::call('signport:selection:invalidate', $arguments);

    expect($run(['request' => $this->request, '--reason' => 'because', '--force' => true]))->toBe(1)
        ->and($run(['request' => 'x', '--reason' => 'security', '--force' => true]))->toBe(1)
        ->and(DB::table('selection_authorizations')->value('status'))->toBe('accepted')
        ->and($run(['request' => $this->request, '--reason' => 'wrong_certificate', '--force' => true]))->toBe(0)
        ->and(Artisan::output())->toContain('selections invalidated: 1')
        ->and(DB::table('selection_authorizations')->value('revocation_reason'))->toBe('wrong_certificate');
});

it('is refused by the database whatever the application asks', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    $state = function (Closure $statement): ?string {
        DB::beginTransaction();
        try {
            $statement();

            return null;
        } catch (QueryException $failure) {
            return (string) $failure->getCode();
        } finally {
            DB::rollBack();
        }
    };
    $row = DB::table('selection_authorizations')->where('jti', $jti);
    $revoke = fn (array $values = []) => $state(fn () => (clone $row)->update([
        'status' => 'revoked', 'revoked_at' => Domain::in('0 seconds'), 'revocation_reason' => 'security', ...$values]));

    expect($revoke())->toBeNull()
        ->and($revoke(['revoked_at' => null, 'revocation_reason' => null]))->toBe('23001')
        ->and($revoke(['revocation_reason' => null]))->toBe('23001')
        ->and($revoke(['revoked_at' => null]))->toBe('23001')
        ->and($revoke(['settled_at' => Domain::in('1 second')]))->toBe('23001')
        ->and($revoke(['revocation_reason' => 'Because!']))->toBe('23514')
        ->and($state(fn () => (clone $row)->update(['kid' => null, 'signing_key_id' => null])))->toBe('23001')
        ->and($state(fn () => (clone $row)->update(['revoked_at' => Domain::in('0 seconds'), 'revocation_reason' => 'security'])))->toBe('23001');

    $this->a->attempt($this->request);
    expect($revoke())->toBe('23001');

    // A receipt says the kid of its selection, nothing else.
    $other = $this->a->request();
    $pending = srvIssue($this->a, $other);
    // A pending record may still change status, never its key.
    expect($state(fn () => DB::table('selection_authorizations')->where('jti', $pending)->update(['kid' => null, 'signing_key_id' => null])))->toBe('23001')
        ->and($state(function () use ($pending, $other): void {
            DB::table('selection_authorizations')->where('jti', $pending)->update(['status' => 'accepted', 'settled_at' => Domain::in('0 seconds')]);
            DB::table('selection_receipts')->insert(['jti' => $pending, 'tenant_id' => $this->a->tenant, 'signing_request_id' => $other,
                'certificate_sha256' => str_repeat('0', 64), 'kid' => 'another-kid']);
        }))->toBe('23514');
    $copy = [...(array) DB::table('selection_authorizations')->where('jti', $pending)->first(),
        'jti' => (string) Str::uuid7(), 'signing_request_id' => $other, 'kid' => null];
    expect($state(fn () => DB::table('selection_authorizations')->insert($copy)))->toBe('23514');
});

it('rolls back the key and invalidation columns only while they hold nothing', function (): void {
    $migration = 'database/migrations/2026_12_26_000047_bind_selections_to_their_key_and_allow_invalidation.php';
    $rollback = fn () => Artisan::call('migrate:rollback', ['--force' => true, '--path' => [$migration]]);

    expect($rollback())->toBe(0)->and(DB::getSchemaBuilder()->hasColumn('selection_authorizations', 'kid'))->toBeFalse()
        ->and(Artisan::call('migrate', ['--force' => true]))->toBe(0);
    srvIssue($this->a, $this->request);
    expect($rollback)->toThrow(LogicException::class)
        ->and(DB::getSchemaBuilder()->hasColumn('selection_authorizations', 'kid'))->toBeTrue();
});

function srvWaiting(int $sessions): void
{
    $deadline = hrtime(true) + 20_000_000_000;
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(2_000);
    }
}

it('invalidates once when two operators and a receipt compete', function (): void {
    $jti = srvIssue($this->a, $this->request);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $child = fn (string ...$arguments): Child => $this->hub->child([], base_path('tests/Integration/selection-child.php'), ...$arguments);
    $processes = [$child('invalidate', $this->a->user, $this->request), $child('invalidate', $this->a->user, $this->request),
        $child('accept-keyed', $this->a->user, $this->request, $jti)];
    srvWaiting(3);
    $this->other->exec('COMMIT');
    $answers = array_map(static fn (Child $process): string => $process->line(), $processes);

    // Either order is legal for the receipt; the selection ends revoked and is counted by exactly one operator.
    $counts = [$answers[0], $answers[1]];
    sort($counts);
    expect($counts)->toBe(['ok 0', 'ok 1'])
        ->and($answers[2])->toBeIn(['ok accepted', 'refused conflict'])
        ->and(srvStatus($jti))->toBe('revoked')
        ->and(DB::table('audit_events')->where('event_type', 'selection.invalidated')->count())->toBe(1)
        ->and(DB::table('selection_receipts')->count())->toBe($answers[2] === 'ok accepted' ? 1 : 0);
});

// The rehearsal of docs/operations/authorization-key-rotation.md, with the operator's own commands.
it('rehearses a rotation: old trust lasts its window, a revocation ends it, the new key carries on', function (): void {
    $old = $this->kid;
    [$accepted, $pending, $later] = [$this->request, $this->a->request(), $this->a->request()];
    srvAccept($this->a, $accepted, srvIssue($this->a, $accepted));
    $underOld = srvIssue($this->a, $pending);

    $new = srvRotate();
    expect($this->hub->status($old))->toBe('verify_only')->and($this->hub->status($new))->toBe('active');
    // What was issued under the old key is still honoured inside its window; new issuance uses the new key.
    srvAccept($this->a, $pending, $underOld);
    $fresh = srvIssue($this->a, $later);
    expect(DB::table('selection_authorizations')->where('jti', $fresh)->value('kid'))->toBe($new);

    srvRevokeKey($old);
    expect(srvStatus($underOld))->toBe('revoked')
        ->and(srvStarts($this->a, $accepted))->toBe(Refusal::Conflict);
    // The signer selects again, under the new key, and goes on.
    srvAccept($this->a, $accepted, srvIssue($this->a, $accepted));
    srvAccept($this->a, $later, $fresh);
    expect(srvStarts($this->a, $accepted))->toBeNull()
        ->and(srvStarts($this->a, $later))->toBeNull();
});

it('finds the request only for its bound signer in an active membership', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    $withdraw = fn (string $user, string $request) => srvRefusal(fn () => app(SelectionInvalidation::class)->withdraw($user, $request, $jti));

    // Another active member of the same workspace is not the signer either.
    $colleague = Domain::user('colleague@example.test');
    Domain::member($this->a->tenant, $colleague);

    expect($withdraw($colleague, $this->request))->toBe(Refusal::NotFound)
        ->and($withdraw($this->b->user, $this->request))->toBe(Refusal::NotFound)
        ->and($withdraw($this->a->user, $this->b->request()))->toBe(Refusal::NotFound)
        ->and(srvStatus($jti))->toBe('accepted')
        ->and($withdraw($this->a->user, $this->request))->toBeNull()
        ->and(srvStatus($jti))->toBe('revoked');
});

it('keeps the selection of a request with an attempt under way', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    expect(srvStarts($this->a, $this->request))->toBeNull()
        ->and(srvRefusal(fn () => app(SelectionInvalidation::class)->withdraw($this->a->user, $this->request, $jti)))->toBe(Refusal::Conflict)
        ->and(srvStatus($jti))->toBe('accepted');
});

it('withdraws once when the signer asks twice at once', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $child = fn (): Child => $this->hub->child([], base_path('tests/Integration/selection-child.php'), 'withdraw', $this->a->user, $this->request, $jti);
    $processes = [$child(), $child()];
    srvWaiting(2);
    $this->other->exec('COMMIT');
    $answers = array_map(static fn (Child $process): string => $process->line(), $processes);
    sort($answers);

    expect($answers)->toBe(['ok 0', 'ok 1'])
        ->and(DB::table('audit_events')->where('event_type', 'selection.invalidated')->count())->toBe(1);
});

it('leaves the selection of a request that ended as it was', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    DB::update("UPDATE signing_requests SET status = 'cancelled' WHERE id = ?", [$this->request]);

    expect(srvRefusal(fn () => app(SelectionInvalidation::class)->withdraw($this->a->user, $this->request, $jti)))->toBe(Refusal::Conflict)
        ->and(srvStatus($jti))->toBe('accepted');
});

it('decides a withdrawal and a receipt of the same selection one after the other', function (): void {
    $jti = srvIssue($this->a, $this->request);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $child = fn (string $action): Child => $this->hub->child([], base_path('tests/Integration/selection-child.php'), $action, $this->a->user, $this->request, $jti);
    $processes = [$child('withdraw'), $child('accept-keyed')];
    srvWaiting(2);
    $this->other->exec('COMMIT');
    [$withdrawn, $received] = array_map(static fn (Child $process): string => $process->line(), $processes);

    // Whatever the order, nothing stays accepted behind a withdrawal that was reported.
    expect($withdrawn)->toBe('ok 1')->and($received)->toBeIn(['ok accepted', 'refused conflict'])->and(srvStatus($jti))->toBe('revoked');
});

it('lets a withdrawal or the start of an attempt win, never both', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    $engine = TransportFixture::fresh();
    $engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $withdrawing = $this->hub->child([], base_path('tests/Integration/selection-child.php'), 'withdraw', $this->a->user, $this->request, $jti);
    $starting = $this->hub->child([
        'ENGINE_BASE_URL' => $engine->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN, 'CHILD_USER' => $this->a->user,
        'CHILD_CERT' => Dispatch::certificate(), 'CHILD_CHAIN' => (string) json_encode([Dispatch::certificate()]), 'CHILD_ORIGIN' => Hub::ORIGIN,
    ], base_path('tests/Support/engine-child.php'), 'start', $this->a->tenant, $this->request);
    srvWaiting(2);
    $this->other->exec('COMMIT');
    $withdrawn = $withdrawing->line();
    $started = str_starts_with($starting->line(), 'started ');

    $attempts = DB::table('signing_attempts')->where('signing_request_id', $this->request)->count();
    expect([$withdrawn, $started, $attempts, srvStatus($jti)])->toBeIn([
        ['ok 1', false, 0, 'revoked'],
        ['refused conflict', true, 1, 'accepted'],
    ]);
});

it('never leaves a withdrawn selection live beside a new issuance', function (): void {
    $jti = srvIssue($this->a, $this->request);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $child = fn (string ...$arguments): Child => $this->hub->child([], base_path('tests/Integration/selection-child.php'), ...$arguments);
    $processes = [$child('withdraw', $this->a->user, $this->request, $jti), $child('issue', $this->a->user, $this->request)];
    srvWaiting(2);
    $this->other->exec('COMMIT');
    [$withdrawn, $issued] = array_map(static fn (Child $process): string => $process->line(), $processes);

    // Withdrawal first: the old one is revoked. Issuance first: it is superseded and the late withdrawal is refused.
    $next = substr($issued, 3);
    expect($issued)->toStartWith('ok ')->and($next)->not->toBe($jti)
        ->and([$withdrawn, srvStatus($jti)])->toBeIn([['ok 1', 'revoked'], ['refused conflict', 'superseded']])
        ->and(srvStatus($next))->toBe('pending');
});

it('withdraws once when the key is revoked at the same time', function (): void {
    $jti = srvIssue($this->a, $this->request);
    srvAccept($this->a, $this->request, $jti);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $withdrawing = $this->hub->child([], base_path('tests/Integration/selection-child.php'), 'withdraw', $this->a->user, $this->request, $jti);
    srvWaiting(1);
    $revoking = $this->hub->artisan('signport:keys:revoke', $this->kid, '--reason=compromise', '--force');
    usleep(500_000);
    $this->other->exec('COMMIT');

    expect($withdrawing->line())->toBeIn(['ok 1', 'ok 0'])->and($revoking->wait())->toBe(0)
        ->and(srvStatus($jti))->toBe('revoked')
        ->and(srvRefusal(fn () => srvAccept($this->a, $this->request, $jti)))->toBe(Refusal::Conflict);
});

it('does not let an operator claim a reason the Hub records by itself', function (string $reason): void {
    $jti = srvIssue($this->a, $this->request);

    $this->artisan('signport:selection:invalidate', ['request' => $this->request, '--reason' => $reason, '--force' => true])->assertFailed();
    expect(srvStatus($jti))->toBe('pending');
})->with(['key_revoked', 'signer_withdrawn']);

it('orders a key revocation after a receipt already being decided, and before the next one', function (): void {
    $jti = srvIssue($this->a, $this->request);
    $second = $this->a->request();
    $next = srvIssue($this->a, $second);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $accepting = $this->hub->child([], base_path('tests/Integration/selection-child.php'), 'accept-keyed', $this->a->user, $this->request, $jti);
    srvWaiting(1);
    $revoking = $this->hub->artisan('signport:keys:revoke', $this->kid, '--reason=compromise', '--force');
    usleep(500_000);
    // The receipt holds the keyring fence: the revocation writes nothing until its outcome.
    expect($revoking->isRunning())->toBeTrue()->and($this->hub->status($this->kid))->toBe('active')
        ->and(Hub::files()->isTombstoned($this->kid))->toBeFalse();
    $this->other->exec('COMMIT');

    expect($accepting->line())->toBe('ok accepted')
        ->and($revoking->wait())->toBe(0)
        ->and(srvRefusal(fn () => srvAccept($this->a, $second, $next)))->toBe(Refusal::Conflict)
        ->and(srvStarts($this->a, $this->request))->toBe(Refusal::Conflict);
});

it('holds the keyring fence while an attempt starts on a selection', function (): void {
    srvAccept($this->a, $this->request, srvIssue($this->a, $this->request));
    $engine = TransportFixture::fresh();
    $engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    $this->other = Postgres::connect();
    $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    $starting = $this->hub->child([
        'ENGINE_BASE_URL' => $engine->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN, 'CHILD_USER' => $this->a->user,
        'CHILD_CERT' => Dispatch::certificate(), 'CHILD_CHAIN' => (string) json_encode([Dispatch::certificate()]), 'CHILD_ORIGIN' => Hub::ORIGIN,
    ], base_path('tests/Support/engine-child.php'), 'start', $this->a->tenant, $this->request);
    srvWaiting(1);
    $revoking = $this->hub->artisan('signport:keys:revoke', $this->kid, '--reason=compromise', '--force');
    usleep(500_000);
    expect($revoking->isRunning())->toBeTrue()->and(Hub::files()->isTombstoned($this->kid))->toBeFalse();
    $this->other->exec('COMMIT');

    expect($starting->line())->toStartWith('started ')
        ->and($revoking->wait())->toBe(0);
});
