<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Tests\Support\Domain;
use Tests\Support\Hub;

// The selection record by direct SQL: what the database refuses, whatever a later service does.

const SSA_MIGRATION = 'database/migrations/2026_12_25_000045_create_selection_authorizations.php';
const SSA_RECEIPTS = 'database/migrations/2026_12_25_000046_create_selection_receipts.php';

beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** The SQLSTATE a statement is refused with, or null if it would succeed. It always rolls back. */
function ssaRefusal(Closure $statement): ?string
{
    DB::beginTransaction();
    try {
        $statement();

        return null;
    } catch (QueryException $e) {
        return (string) $e->getCode();
    } finally {
        DB::rollBack();
    }
}

/** @return array<string, mixed> a pending selection of the request, as a later issuance would write it */
function ssaRow(Domain $domain, string $request, array $overrides = []): array
{
    $installation = DB::selectOne('SELECT instance_id, issuer_origin, restore_epoch FROM installation');
    $issued = Domain::in('0 seconds');

    return [
        'jti' => (string) Str::uuid7(), 'tenant_id' => $domain->tenant, 'signing_request_id' => $request,
        'signer_membership_id' => $domain->membership,
        'document_version_id' => DB::table('signing_requests')->where('id', $request)->value('document_version_id'),
        'instance_id' => $installation->instance_id, 'origin' => $installation->issuer_origin, 'restore_epoch' => $installation->restore_epoch,
        'issued_at' => $issued, 'expires_at' => ssaAfter($issued, '120 seconds'),
        ...$overrides,
    ];
}

function ssaAfter(string $from, string $interval): string
{
    return DB::selectOne('SELECT ?::timestamptz + ?::interval AS t', [$from, $interval])->t;
}

function ssaInsert(array $row): void
{
    DB::table('selection_authorizations')->insert($row);
}

function ssaPending(Domain $domain, ?string $request = null): string
{
    $row = ssaRow($domain, $request ?? $domain->request());
    ssaInsert($row);

    return $row['jti'];
}

/** @param array<string, mixed> $values */
function ssaUpdate(string $jti, array $values): ?string
{
    return ssaRefusal(fn () => DB::table('selection_authorizations')->where('jti', $jti)->update($values));
}

/** An accepted selection commits only together with its receipt. */
function ssaSettle(string $jti, string $status): void
{
    DB::transaction(function () use ($jti, $status): void {
        DB::table('selection_authorizations')->where('jti', $jti)->update(['status' => $status, 'settled_at' => Domain::in('0 seconds')]);
        if ($status === 'accepted') {
            ssaReceipt($jti);
        }
    });
}

/** @param array<string, mixed> $overrides */
function ssaReceipt(string $jti, array $overrides = []): void
{
    $selection = DB::table('selection_authorizations')->where('jti', $jti)->first(['tenant_id', 'signing_request_id']);
    DB::table('selection_receipts')->insert([
        'jti' => $jti, 'tenant_id' => $selection->tenant_id, 'signing_request_id' => $selection->signing_request_id,
        'certificate_sha256' => hash('sha256', 'synthetic certificate'), ...$overrides,
    ]);
}

it('accepts no selection without its one immutable receipt', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $jti = ssaPending($a);
    $other = $a->request();
    $accept = fn () => DB::table('selection_authorizations')->where('jti', $jti)->update(['status' => 'accepted', 'settled_at' => Domain::in('0 seconds')]);
    $atCommit = fn () => DB::statement('SET CONSTRAINTS ALL IMMEDIATE');
    $with = fn (array $overrides) => ssaRefusal(function () use ($accept, $jti, $overrides): void {
        $accept();
        ssaReceipt($jti, $overrides);
    });

    expect(ssaRefusal(function () use ($accept, $atCommit): void {
        $accept();
        $atCommit();
    }))->toBe('23514')
        ->and(ssaRefusal(fn () => ssaReceipt($jti)))->toBe('23514')
        ->and(ssaRefusal(function () use ($accept, $atCommit, $jti): void {
            $accept();
            ssaReceipt($jti);
            $atCommit();
        }))->toBeNull()
        ->and($with(['tenant_id' => $b->tenant]))->toBe('23503')
        ->and($with(['signing_request_id' => $other]))->toBe('23503')
        ->and($with(['jti' => (string) Str::uuid7()]))->toBe('23503')
        ->and($with(['certificate_sha256' => null]))->toBe('23502')
        ->and($with(['certificate_sha256' => 'abc']))->toBe('23514');

    ssaSettle($jti, 'accepted');
    $receipt = fn () => DB::table('selection_receipts')->where('jti', $jti);
    expect(ssaRefusal(fn () => ssaReceipt($jti)))->toBe('23505')
        ->and(ssaRefusal(fn () => $receipt()->update(['certificate_sha256' => str_repeat('0', 64)])))->toBe('23001')
        ->and(ssaRefusal(fn () => $receipt()->delete()))->toBe('23001')
        ->and(ssaRefusal(fn () => DB::statement('TRUNCATE selection_receipts')))->toBe('23001');
});

it('binds a selection to the tenant, request, signer and immutable version of one row', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $request = $a->request();
    $foreign = $b->request();
    $colleague = Domain::member($a->tenant, Domain::user('colleague@example.test'));
    $insert = fn (array $overrides) => ssaRefusal(fn () => ssaInsert(ssaRow($a, $request, $overrides)));

    expect($insert([]))->toBeNull()
        ->and($insert(['tenant_id' => $b->tenant]))->toBe('23503')
        ->and($insert(['signer_membership_id' => $colleague]))->toBe('23503')
        ->and($insert(['signer_membership_id' => $b->membership]))->toBe('23503')
        ->and($insert(['document_version_id' => $a->version()]))->toBe('23503')
        ->and($insert(['signing_request_id' => $foreign]))->toBe('23503')
        ->and($insert(['signing_request_id' => (string) Str::uuid7()]))->toBe('23503');
});

it('binds a selection to the current installation and an open request', function (): void {
    $a = $this->a;
    $request = $a->request();
    $insert = fn (array $overrides) => ssaRefusal(fn () => ssaInsert(ssaRow($a, $request, $overrides)));

    expect($insert(['instance_id' => (string) Str::uuid7()]))->toBe('23514')
        ->and($insert(['origin' => 'https://console.example.test']))->toBe('23514')
        ->and($insert(['restore_epoch' => 7]))->toBe('23514');
    DB::table('signing_requests')->where('id', $request)->update(['status' => 'cancelled']);
    expect($insert([]))->toBe('23514');
});

it('keeps a positive lifetime of at most 180 seconds, issued now', function (): void {
    $a = $this->a;
    $request = $a->request();
    $now = Domain::in('0 seconds');
    $at = fn (string $from, string $to) => ssaRefusal(fn () => ssaInsert(ssaRow($a, $request, [
        'issued_at' => ssaAfter($now, $from), 'expires_at' => ssaAfter($now, $to),
    ])));

    expect($at('0 seconds', '180 seconds'))->toBeNull()
        ->and($at('0 seconds', '181 seconds'))->toBe('23514')
        ->and($at('10 seconds', '10 seconds'))->toBe('23514')
        ->and($at('20 seconds', '10 seconds'))->toBe('23514')
        ->and($at('-150 seconds', '-1 seconds'))->toBe('23514')
        ->and($at('10 seconds', '120 seconds'))->toBe('23514')
        ->and($at('60 seconds', '120 seconds'))->toBe('23514');
});

it('has a closed status that starts pending', function (): void {
    $a = $this->a;
    $request = $a->request();
    $insert = fn (array $overrides) => ssaRefusal(fn () => ssaInsert(ssaRow($a, $request, $overrides)));

    foreach (['accepted', 'superseded', 'revoked', 'consumed'] as $status) {
        expect($insert(['status' => $status, 'settled_at' => Domain::in('0 seconds')]))->toBe('23514', $status);
    }
    expect($insert(['settled_at' => Domain::in('0 seconds')]))->toBe('23514');
    $jti = ssaPending($a, $request);
    expect(ssaUpdate($jti, ['status' => 'expired', 'settled_at' => Domain::in('0 seconds')]))->toBe('23514')
        ->and(ssaUpdate($jti, ['status' => 'superseded']))->toBe('23514');
});

it('keeps one jti for one record and one pending selection per request', function (): void {
    $a = $this->a;
    $request = $a->request();
    $jti = ssaPending($a, $request);

    expect(ssaRefusal(fn () => ssaInsert(ssaRow($a, $request))))->toBe('23505')
        ->and(ssaRefusal(fn () => ssaInsert(ssaRow($a, $a->request(), ['jti' => $jti]))))->toBe('23505')
        ->and(ssaRefusal(fn () => ssaInsert(ssaRow($a, $a->request()))))->toBeNull();
    ssaSettle($jti, 'superseded');
    expect(ssaRefusal(fn () => ssaInsert(ssaRow($a, $request))))->toBeNull()
        ->and(ssaRefusal(fn () => ssaInsert(ssaRow($a, $request, ['jti' => $jti]))))->toBe('23505');
});

it('settles once and never reactivates', function (string $status): void {
    $jti = ssaPending($this->a);
    ssaSettle($jti, $status);
    $now = Domain::in('0 seconds');

    expect(ssaUpdate($jti, ['status' => 'pending', 'settled_at' => null]))->toBe('23001');
    foreach (['accepted', 'superseded', 'revoked'] as $next) {
        expect(ssaUpdate($jti, ['status' => $next, 'settled_at' => $now]))->toBe('23001', "$status to $next");
    }
})->with(['accepted', 'superseded', 'revoked']);

it('never rewrites or removes what a selection is bound to', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $jti = ssaPending($a);
    $changes = [
        'jti' => (string) Str::uuid7(), 'tenant_id' => $b->tenant, 'signing_request_id' => $a->request(),
        'signer_membership_id' => $b->membership, 'document_version_id' => $a->version(), 'instance_id' => (string) Str::uuid7(),
        'origin' => 'https://console.example.test', 'restore_epoch' => 7, 'issued_at' => Domain::in('-1 second'), 'expires_at' => Domain::in('150 seconds'),
    ];

    foreach ($changes as $column => $value) {
        expect(ssaUpdate($jti, [$column => $value]))->toBe('23001', $column);
    }
    expect(ssaRefusal(fn () => DB::table('selection_authorizations')->where('jti', $jti)->delete()))->toBe('23001')
        // The receipts' foreign key refuses a plain truncate first; the trigger refuses the cascading one.
        ->and(ssaRefusal(fn () => DB::statement('TRUNCATE selection_authorizations')))->toBe('0A000')
        ->and(ssaRefusal(fn () => DB::statement('TRUNCATE selection_authorizations CASCADE')))->toBe('23001');
});

it('accepts only while the request is open, the installation unrestored and the receipt in time', function (): void {
    $a = $this->a;
    $accept = fn (string $jti) => ssaUpdate($jti, ['status' => 'accepted', 'settled_at' => Domain::in('0 seconds')]);

    $lateRow = ssaRow($a, $a->request(), ['expires_at' => Domain::in('2 seconds')]);
    ssaInsert($lateRow);
    $late = $lateRow['jti'];
    $withinRow = ssaRow($a, $a->request(), ['expires_at' => Domain::in('22 seconds')]);
    ssaInsert($withinRow);
    $within = $withinRow['jti'];
    DB::selectOne('SELECT pg_sleep_until(?::timestamptz + interval \'31 seconds\')', [$lateRow['expires_at']]);
    $request = $a->request();
    $cancelled = ssaPending($a, $request);
    DB::table('signing_requests')->where('id', $request)->update(['status' => 'cancelled']);

    expect($accept($within))->toBeNull()
        ->and($accept($late))->toBe('23514')
        ->and($accept($cancelled))->toBe('23514')
        // Leaving the pending slot stays possible when acceptance is not.
        ->and(ssaUpdate($late, ['status' => 'superseded', 'settled_at' => Domain::in('0 seconds')]))->toBeNull()
        ->and(ssaUpdate($cancelled, ['status' => 'revoked', 'settled_at' => Domain::in('0 seconds')]))->toBeNull();

    DB::update('UPDATE installation SET restore_epoch = restore_epoch + 1');
    expect($accept($within))->toBe('23514');
});

it('rolls back and applies again while empty, and keeps its records otherwise', function (): void {
    $rollback = fn () => Artisan::call('migrate:rollback', ['--force' => true, '--path' => [SSA_RECEIPTS, SSA_MIGRATION]]);
    $migrate = fn () => Artisan::call('migrate', ['--force' => true]);

    expect($rollback())->toBe(0)->and(Schema::hasTable('selection_authorizations'))->toBeFalse()
        ->and(Schema::hasTable('selection_receipts'))->toBeFalse();
    expect($migrate())->toBe(0)->and(Schema::hasTable('selection_receipts'))->toBeTrue();

    // A pending record: the empty receipts go back, the authorizations stay.
    $jti = ssaPending($this->a);
    expect($rollback)->toThrow(LogicException::class)
        ->and(DB::table('selection_authorizations')->where('jti', $jti)->exists())->toBeTrue();

    expect($migrate())->toBe(0);
    ssaSettle($jti, 'accepted');
    expect($rollback)->toThrow(LogicException::class)
        ->and(DB::table('selection_receipts')->where('jti', $jti)->exists())->toBeTrue();
});

it('keeps the accepted selection exclusive even under a fresh jti', function (): void {
    $a = $this->a;
    $request = $a->request();
    $jti = ssaPending($a, $request);
    ssaSettle($jti, 'accepted');

    expect(ssaRefusal(fn () => ssaInsert(ssaRow($a, $request))))->toBe('23505');
});

it('refuses issuance and acceptance during recovery', function (): void {
    $a = $this->a;
    $jti = ssaPending($a);
    $row = ssaRow($a, $a->request());
    DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7(), restore_epoch = restore_epoch + 1");
    $row['restore_epoch']++;

    expect(ssaRefusal(fn () => ssaInsert($row)))->toBe('23514')
        ->and(ssaUpdate($jti, ['status' => 'accepted', 'settled_at' => Domain::in('0 seconds')]))->toBe('23514');
});
