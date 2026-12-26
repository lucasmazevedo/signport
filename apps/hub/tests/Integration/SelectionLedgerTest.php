<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\OperatingMode;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Refusal;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Signatures\SelectionBinding;
use App\Domain\Signatures\SelectionLedger;
use App\Domain\Tenancy\AuthoritySuspension;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Child;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Invited;
use Tests\Support\Postgres;

// The selection ledger on PostgreSQL. Every step the caller would add is synthetic: no token and no certificate.

beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
    $this->request = $this->a->request();
    $this->ledger = sltLedger();
});

afterEach(function (): void {
    unset($this->other);
    $this->hub->destroy();
});

function sltLedger(?string $console = 'https://console.example.test'): SelectionLedger
{
    return new SelectionLedger(DB::connection(), app(InstallationIdentity::class), app(OperatingMode::class), app(TenantContext::class), $console, app(AuditRecorder::class));
}

function sltIssue(string $user, string $request): SelectionBinding
{
    return sltLedger()->issue($user, $request, static fn (SelectionBinding $binding): SelectionBinding => $binding);
}

/** The receipt an acceptance requires, with a synthetic digest. */
function sltBind(SelectionBinding $binding): bool
{
    return DB::table('selection_receipts')->insert([
        'jti' => $binding->jti, 'tenant_id' => $binding->tenantId, 'signing_request_id' => $binding->requestId,
        'certificate_sha256' => hash('sha256', 'synthetic certificate'),
    ]);
}

function sltAccept(string $user, string $request, string $jti): void
{
    sltLedger()->accept($user, $request, $jti, static fn (SelectionBinding $binding): bool => sltBind($binding));
}

function sltRefusal(Closure $action): ?Refusal
{
    try {
        $action();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

/** @return list<string> the statuses of a request's selections, oldest first */
function sltStatuses(string $request): array
{
    return DB::table('selection_authorizations')->where('signing_request_id', $request)->orderBy('jti')->pluck('status')->all();
}

/** @return array{Invited, string} an accepted invitation of Bia */
function sltInvitation(): array
{
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $people = Invited::people();
    // Set a short initial deadline before insert, keeping every production constraint and trigger active.
    DB::unprepared(<<<'SQL'
        CREATE FUNCTION pg_temp.short_invitation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.expires_at := clock_timestamp() + interval '6 seconds';
            RETURN NEW;
        END $$;
        CREATE TRIGGER short_invitation BEFORE INSERT ON application_signing_requests
            FOR EACH ROW EXECUTE FUNCTION pg_temp.short_invitation();
        SQL);
    try {
        [$request, $token] = $people->invite(days: 1);
    } finally {
        DB::unprepared('DROP TRIGGER short_invitation ON application_signing_requests');
    }
    app(HostedInvitation::class)->claim($people->bia, $request, hash('sha256', $token));

    return [$people, $request];
}

function sltWaiting(int $sessions): void
{
    $deadline = hrtime(true) + 20_000_000_000;
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(2_000);
    }
}

it('records a selection bound only to what the Hub holds, for at most 180 whole seconds', function (): void {
    $binding = sltIssue($this->a->user, $this->request);
    $installation = DB::table('installation')->first();
    $row = DB::selectOne('SELECT *, extract(epoch FROM issued_at)::text AS iat, extract(epoch FROM expires_at)::text AS exp FROM selection_authorizations WHERE jti = ?', [$binding->jti]);

    expect([$binding->tenantId, $binding->requestId, $binding->membershipId, $binding->documentId])
        ->toBe([$this->a->tenant, $this->request, $this->a->membership, $this->a->document])
        ->and($binding->documentVersionId)->toBe(DB::table('signing_requests')->where('id', $this->request)->value('document_version_id'))
        ->and([$binding->instanceId, $binding->origin, $binding->restoreEpoch])->toBe([$installation->instance_id, Hub::ORIGIN, $installation->restore_epoch])
        ->and($binding->expiresAt - $binding->issuedAt)->toBe(180)
        ->and((float) $row->iat)->toBe((float) $binding->issuedAt)
        ->and((float) $row->exp)->toBe((float) $binding->expiresAt)
        ->and($row->status)->toBe('pending');
});

it('gives nothing to anyone but the signer of the request', function (): void {
    $colleague = Domain::user('colleague@example.test');
    Domain::member($this->a->tenant, $colleague, 'admin');
    $jti = sltIssue($this->a->user, $this->request)->jti;

    foreach ([$this->b->user, $colleague] as $stranger) {
        expect(sltRefusal(fn () => sltIssue($stranger, $this->request)))->toBe(Refusal::NotFound)
            ->and(sltRefusal(fn () => sltAccept($stranger, $this->request, $jti)))->toBe(Refusal::NotFound);
    }
    expect(sltRefusal(fn () => sltIssue($this->a->user, (string) Str::uuid7())))->toBe(Refusal::NotFound)
        ->and(sltRefusal(fn () => sltIssue($this->a->user, 'x')))->toBe(Refusal::NotFound)
        ->and(sltRefusal(fn () => sltAccept($this->a->user, $this->request, 'x')))->toBe(Refusal::NotFound)
        // A jti of another request of the same signer is not this request's.
        ->and(sltRefusal(fn () => sltAccept($this->a->user, $this->a->request(), $jti)))->toBe(Refusal::Conflict)
        ->and(sltRefusal(fn () => sltAccept($this->a->user, $this->request, (string) Str::uuid7())))->toBe(Refusal::Conflict)
        ->and(sltStatuses($this->request))->toBe(['pending']);
});

it('refuses every configuration that does not separate the App from the Console', function (?string $console): void {
    $ran = false;

    expect(sltRefusal(fn () => sltLedger($console)->issue($this->a->user, $this->request, function () use (&$ran): void {
        $ran = true;
    })))->toBe(Refusal::Unavailable)
        ->and($ran)->toBeFalse()
        ->and(sltStatuses($this->request))->toBe([]);
})->with([
    'invalid port' => ['https://console.example.test:99999'], 'invalid host' => ['https://-bad.example.test'],
    'unset, the single-domain fallback' => [null], 'empty' => [''], 'the App origin' => [Hub::ORIGIN],
    'the App host on another port' => [Hub::ORIGIN.':8443'], 'a trailing dot' => [Hub::ORIGIN.'.'], 'not https' => ['http://console.example.test'],
]);

it('supersedes the pending selection and accepts only the newest, once', function (): void {
    $first = sltIssue($this->a->user, $this->request)->jti;
    $second = sltIssue($this->a->user, $this->request)->jti;
    $bound = [];
    $bind = function (SelectionBinding $binding) use (&$bound): bool {
        $bound[] = $binding->jti;

        return sltBind($binding);
    };

    expect(sltRefusal(fn () => $this->ledger->accept($this->a->user, $this->request, $first, $bind)))->toBe(Refusal::Conflict);
    $this->ledger->accept($this->a->user, $this->request, $second, $bind);
    expect(sltRefusal(fn () => $this->ledger->accept($this->a->user, $this->request, $second, $bind)))->toBe(Refusal::Conflict)
        ->and(sltRefusal(fn () => sltIssue($this->a->user, $this->request)))->toBe(Refusal::Conflict)
        ->and($bound)->toBe([$second])
        ->and(sltStatuses($this->request))->toBe(['superseded', 'accepted']);
});

it('keeps nothing when the step of an issuance fails or changes what it relied on', function (): void {
    $kept = sltIssue($this->a->user, $this->request)->jti;

    expect(fn () => $this->ledger->issue($this->a->user, $this->request, static fn () => throw new RuntimeException('synthetic')))
        ->toThrow(RuntimeException::class, 'synthetic')
        ->and(sltRefusal(fn () => $this->ledger->issue($this->a->user, $this->request, function (): void {
            DB::table('signing_requests')->where('id', $this->request)->update(['status' => 'cancelled']);
        })))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_requests')->where('id', $this->request)->value('status'))->toBe('open')
        ->and(DB::table('selection_authorizations')->pluck('status', 'jti')->all())->toBe([$kept => 'pending']);
});

it('stays pending when the binding does not happen', function (): void {
    $jti = sltIssue($this->a->user, $this->request)->jti;
    $accept = fn (Closure $bind) => $this->ledger->accept($this->a->user, $this->request, $jti, $bind);

    expect(sltRefusal(fn () => $accept(static fn (): bool => false)))->toBe(Refusal::Conflict)
        ->and(fn () => $accept(static fn () => throw new RuntimeException('synthetic')))->toThrow(RuntimeException::class, 'synthetic')
        ->and(sltRefusal(fn () => $accept(function (SelectionBinding $binding): bool {
            $this->a->attempt($this->request);

            return sltBind($binding);
        })))->toBe(Refusal::Conflict)
        // Saying it was bound, with nothing persisted, is refused.
        ->and(sltRefusal(fn () => $accept(static fn (): bool => true)))->toBe(Refusal::Conflict)
        ->and(DB::table('selection_receipts')->count())->toBe(0)
        ->and(DB::table('signing_attempts')->count())->toBe(0)
        ->and(sltStatuses($this->request))->toBe(['pending'])
        ->and(DB::table('selection_authorizations')->value('settled_at'))->toBeNull();
});

it('holds the request against a concurrent change while the step runs', function (): void {
    $other = Postgres::connect();
    $seen = $this->ledger->issue($this->a->user, $this->request, fn (): ?string => Postgres::sqlState($other, "SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR SHARE NOWAIT"));

    expect($seen)->toBe('55P03');
});

it('refuses a cancelled request and one with an attempt under way', function (): void {
    $jti = sltIssue($this->a->user, $this->request)->jti;
    $busy = $this->a->request();
    $busyJti = sltIssue($this->a->user, $busy)->jti;
    $this->a->attempt($busy);
    DB::table('signing_requests')->where('id', $this->request)->update(['status' => 'cancelled']);

    foreach ([[$this->request, $jti], [$busy, $busyJti]] as [$request, $pending]) {
        expect(sltRefusal(fn () => sltIssue($this->a->user, $request)))->toBe(Refusal::Conflict)
            ->and(sltRefusal(fn () => sltAccept($this->a->user, $request, $pending)))->toBe(Refusal::Conflict);
    }
});

it('refuses a suspended authority', function (string $kind): void {
    $jti = sltIssue($this->a->user, $this->request)->jti;
    app(AuthoritySuspension::class)->suspend($kind, match ($kind) {
        'membership' => $this->a->membership, 'user' => $this->a->user, default => $this->a->tenant,
    });

    expect(sltRefusal(fn () => sltIssue($this->a->user, $this->request)))->toBe(Refusal::NotFound)
        ->and(sltRefusal(fn () => sltAccept($this->a->user, $this->request, $jti)))->toBe(Refusal::NotFound);
})->with(['membership', 'user', 'tenant']);

it('accepts up to 30 seconds past exp and no later', function (): void {
    $issued = sltIssue($this->a->user, $this->request);
    $seed = DB::table('selection_authorizations')->where('jti', $issued->jti)->first();
    $rows = [];
    foreach ([3, 23] as $seconds) {
        $row = (array) $seed;
        $row['jti'] = (string) Str::uuid7();
        $row['signing_request_id'] = $this->a->request();
        $row['document_version_id'] = DB::table('signing_requests')->where('id', $row['signing_request_id'])->value('document_version_id');
        $row['expires_at'] = Domain::in("$seconds seconds");
        DB::table('selection_authorizations')->insert($row);
        $rows[] = $row;
    }
    [$late, $within] = $rows;
    DB::selectOne("SELECT pg_sleep_until(?::timestamptz + interval '31 seconds')", [$late['expires_at']]);
    expect(sltRefusal(fn () => sltAccept($this->a->user, $late['signing_request_id'], $late['jti'])))->toBe(Refusal::Conflict)
        ->and(sltRefusal(fn () => sltAccept($this->a->user, $within['signing_request_id'], $within['jti'])))->toBeNull();
});

it('accepts nothing issued before a restore and nothing while recovering', function (): void {
    $jti = sltIssue($this->a->user, $this->request)->jti;
    DB::update('UPDATE installation SET restore_epoch = restore_epoch + 1');
    expect(sltRefusal(fn () => sltAccept($this->a->user, $this->request, $jti)))->toBe(Refusal::Conflict);

    DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7(), restore_epoch = restore_epoch + 1");
    expect(sltRefusal(fn () => sltIssue($this->a->user, $this->request)))->toBe(Refusal::Unavailable)
        ->and(sltRefusal(fn () => sltAccept($this->a->user, $this->request, $jti)))->toBe(Refusal::Unavailable);
});

it('never outlives nor extends an accepted invitation', function (): void {
    [$people, $request] = sltInvitation();
    $binding = sltIssue($people->bia, $request);
    $ends = (int) DB::selectOne('SELECT floor(extract(epoch FROM expires_at))::bigint AS e FROM application_signing_requests WHERE request_id = ?', [$request])->e;
    expect($binding->expiresAt)->toBe($ends)->and($binding->expiresAt - $binding->issuedAt)->toBeLessThanOrEqual(6);

    DB::selectOne('SELECT pg_sleep_until(to_timestamp(?))', [$ends + 1]);
    expect(sltRefusal(fn () => sltIssue($people->bia, $request)))->toBe(Refusal::Conflict);

    // The 30 seconds of a receipt do not reach past the invitation.
    expect(sltRefusal(fn () => sltAccept($people->bia, $request, $binding->jti)))->toBe(Refusal::Conflict)
        ->and(sltStatuses($request))->toBe(['pending']);
});

it('leaves one pending selection after two simultaneous issuances, and accepts a selection once', function (): void {
    $this->other = Postgres::connect();
    $child = fn (string ...$arguments): Child => $this->hub->child([], base_path('tests/Integration/selection-child.php'), ...$arguments);
    $hold = function (): void {
        $this->other->exec("BEGIN; SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR UPDATE");
    };

    $hold();
    $issuing = [$child('issue', $this->a->user, $this->request), $child('issue', $this->a->user, $this->request)];
    sltWaiting(2);
    $this->other->exec('COMMIT');
    foreach ($issuing as $process) {
        expect($process->line())->toStartWith('ok ');
    }
    $statuses = sltStatuses($this->request);
    sort($statuses);
    expect($statuses)->toBe(['pending', 'superseded']);

    $jti = (string) DB::table('selection_authorizations')->where('status', 'pending')->value('jti');
    $hold();
    $accepting = [$child('accept', $this->a->user, $this->request, $jti), $child('accept', $this->a->user, $this->request, $jti)];
    sltWaiting(2);
    $this->other->exec('COMMIT');
    $answers = array_map(static fn (Child $process): string => $process->line(), $accepting);
    sort($answers);
    expect($answers)->toBe(['ok accepted', 'refused conflict'])
        ->and(DB::table('selection_authorizations')->where('status', 'accepted')->count())->toBe(1);
});

it('refuses both queued actions when cancellation wins the request lock', function (): void {
    $jti = sltIssue($this->a->user, $this->request)->jti;
    $other = Postgres::connect();
    $other->beginTransaction();
    try {
        $other->prepare("UPDATE signing_requests SET status = 'cancelled' WHERE id = ?")->execute([$this->request]);
        $actions = [];
        foreach (['issue', 'accept'] as $action) {
            $actions[] = $this->hub->child([], base_path('tests/Integration/selection-child.php'), $action, $this->a->user, $this->request, $jti);
        }
        sltWaiting(2);
        $other->commit();
    } finally {
        if ($other->inTransaction()) {
            $other->rollBack();
        }
    }
    foreach ($actions as $process) {
        expect($process->line())->toBe('refused conflict');
    }
    expect(sltStatuses($this->request))->toBe(['pending']);
});

it('refuses an empty issue result and an ambient transaction before releasing a selection', function (): void {
    $issue = fn () => $this->ledger->issue($this->a->user, $this->request, static fn () => null);
    expect(sltRefusal($issue))->toBe(Refusal::Conflict)
        ->and(DB::transaction(fn () => sltRefusal(fn () => sltIssue($this->a->user, $this->request))))->toBe(Refusal::Conflict)
        ->and(sltStatuses($this->request))->toBe([]);
});

it('tells only the signer whether a selection was accepted', function (): void {
    expect($this->ledger->accepted($this->a->user, $this->request))->toBeFalse();
    $jti = sltIssue($this->a->user, $this->request)->jti;
    expect($this->ledger->accepted($this->a->user, $this->request))->toBeFalse();
    $this->ledger->accept($this->a->user, $this->request, $jti, sltBind(...));
    expect($this->ledger->accepted($this->a->user, $this->request))->toBeTrue();

    $colleague = Domain::user('colleague@example.test');
    Domain::member($this->a->tenant, $colleague);
    expect(sltRefusal(fn () => $this->ledger->accepted($colleague, $this->request)))->toBe(Refusal::NotFound)
        ->and(sltRefusal(fn () => $this->ledger->accepted($this->b->user, $this->request)))->toBe(Refusal::NotFound);
});
