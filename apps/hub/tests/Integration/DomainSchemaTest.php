<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Domain;
use Tests\Support\Hub;

// The database alone, by direct SQL: what it refuses, whatever the application does.

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
});

afterEach(function (): void {
    $this->hub->destroy();
});

const UNIQUE = '23505';
const FOREIGN = '23503';
const CHECKED = '23514';
const RESTRICTED = '23001';
const NOT_NULL = '23502';

/** The SQLSTATE a statement is refused with, or null if it succeeds. It always rolls back. */
function sqlRefusal(Closure $statement): ?string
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

/** @param array<string, mixed> $values */
function refusedUpdate(string $table, array $values, string $column, string $id): ?string
{
    return sqlRefusal(fn () => DB::table($table)->where($column, $id)->update($values));
}

it('scopes every tenant-owned table and every reference between them by tenant', function (): void {
    $owned = array_column(DB::select(
        "SELECT table_name FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'tenant_id' AND is_nullable = 'NO'"
    ), 'table_name');
    sort($owned);
    // Exact names: a new tenant table, or one that loses its mandatory tenant, is a decision taken here.
    expect($owned)->toBe([
        'api_idempotency_records',
        'application_credentials',
        'application_documents',
        'application_return_urls',
        'application_signing_requests',
        'applications',
        'consents',
        'document_type_labels',
        'document_versions',
        'documents',
        'engine_dispatches',
        'engine_observation_state_summary',
        'engine_observations',
        'engine_preparations',
        'idempotency_records',
        'local_authorizations',
        'selection_authorizations',
        'selection_receipts',
        'signed_artifacts',
        'signing_attempts',
        'signing_finalizations',
        'signing_invitations',
        'signing_requests',
        'signing_results',
        'signing_usage',
        'tenant_memberships',
        'validation_reports',
        'validation_requests',
    ]);
    // Both column lists in the order of the key: the n-th column of the child points at the n-th of the parent.
    $foreign = DB::select(<<<'SQL'
        SELECT c.conrelid::regclass::text AS child, c.confrelid::regclass::text AS parent,
            (SELECT string_agg(a.attname, ',' ORDER BY k.n) FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, n)
                JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) AS source,
            (SELECT string_agg(a.attname, ',' ORDER BY k.n) FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum, n)
                JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum) AS target
        FROM pg_constraint c WHERE c.contype = 'f' AND c.connamespace = 'public'::regnamespace
        SQL);
    $unscoped = [];
    $summaryLinks = [];
    $misaligned = [];
    $finalization = [];
    foreach ($foreign as $key) {
        $link = "$key->child($key->source) -> $key->parent($key->target)";
        $scoped = false;
        foreach (array_map(null, explode(',', $key->source), explode(',', $key->target)) as [$from, $to]) {
            if ($from === 'tenant_id' && $to === 'tenant_id') {
                $scoped = true;
            } elseif (($from === 'tenant_id' || $to === 'tenant_id') && ! ($from === 'tenant_id' && $key->parent === 'tenants' && $to === 'id')) {
                $misaligned[] = $link;
            }
        }
        if (in_array($key->child, $owned, true) && in_array($key->parent, $owned, true) && ! $scoped) {
            $unscoped[] = $link;
        }
        if ($key->child === 'engine_observation_state_summary' && $scoped) {
            $summaryLinks[] = $link;
        }
        if (in_array($key->child, ['signed_artifacts', 'signing_finalizations', 'validation_reports', 'validation_requests'], true)) {
            $finalization[] = $link;
        }
    }
    expect($misaligned)->toBe([]);
    // Both witness references share an attempt with this tenant-scoped preparation.
    expect($summaryLinks)->toContain('engine_observation_state_summary(tenant_id,attempt_id) -> engine_preparations(tenant_id,attempt_id)');
    sort($unscoped);
    expect($unscoped)->toBe([
        'engine_observation_state_summary(attempt_id,restore_epoch,state,earliest_witness_id,earliest_response_seq) -> engine_observations(attempt_id,restore_epoch,summary_state,id,response_seq)',
        'engine_observation_state_summary(attempt_id,restore_epoch,state,latest_witness_id,latest_request_seq) -> engine_observations(attempt_id,restore_epoch,summary_state,id,request_seq)',
    ]);
    $expected = [
        'signed_artifacts(tenant_id,attempt_id) -> signing_finalizations(tenant_id,attempt_id)',
        'signed_artifacts(tenant_id,attempt_id,signing_request_id,document_version_id) -> signing_attempts(tenant_id,id,signing_request_id,document_version_id)',
        'signed_artifacts(tenant_id,attempt_id,validation_report_id) -> validation_reports(tenant_id,attempt_id,id)',
        'signing_finalizations(tenant_id,attempt_id) -> signing_results(tenant_id,attempt_id)',
        'signing_finalizations(tenant_id,attempt_id,restore_epoch) -> signing_attempts(tenant_id,id,restore_epoch)',
        'signing_finalizations(tenant_id,attempt_id,signing_request_id,document_version_id) -> signing_attempts(tenant_id,id,signing_request_id,document_version_id)',
        'validation_reports(tenant_id,attempt_id) -> signing_finalizations(tenant_id,attempt_id)',
        'validation_requests(tenant_id,attempt_id) -> signing_finalizations(tenant_id,attempt_id)',
    ];
    sort($expected);
    sort($finalization);
    expect($finalization)->toBe($expected);
});

it('refuses duplicate and invalid identities, tenants and memberships', function (): void {
    $a = $this->a;
    expect(sqlRefusal(fn () => Domain::user('SIGNER-A@EXAMPLE.TEST')))->toBe(UNIQUE)
        ->and(sqlRefusal(fn () => Domain::member($a->tenant, $a->user)))->toBe(UNIQUE)
        ->and(sqlRefusal(fn () => Domain::member((string) Str::uuid7(), $a->user)))->toBe(FOREIGN)
        ->and(sqlRefusal(fn () => Domain::member($a->tenant, (string) Str::uuid7())))->toBe(FOREIGN)
        ->and(sqlRefusal(fn () => Domain::insert('tenants', ['name' => 'x', 'status' => 'deleted'])))->toBe(CHECKED)
        ->and(refusedUpdate('users', ['status' => 'locked'], 'id', $a->user))->toBe(CHECKED)
        ->and(refusedUpdate('users', ['display_name' => "two\nlines"], 'id', $a->user))->toBe(CHECKED)
        ->and(refusedUpdate('tenant_memberships', ['role' => 'owner'], 'id', $a->membership))->toBe(CHECKED)
        ->and(refusedUpdate('tenant_memberships', ['tenant_id' => $this->b->tenant], 'id', $a->membership))->toBe(RESTRICTED)
        ->and(refusedUpdate('tenant_memberships', ['user_id' => $this->b->user], 'id', $a->membership))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('users')->where('id', $a->user)->delete()))->toBe(FOREIGN)
        // A user may belong to several tenants.
        ->and(sqlRefusal(fn () => Domain::member($this->b->tenant, $a->user)))->toBeNull();
});

it('keeps documents and their versions inside one tenant, and versions immutable', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $version = $a->version();
    $row = (array) DB::table('document_versions')->where('id', $version)->first();
    $copy = function (array $overrides) use ($row) {
        $id = (string) Str::uuid7();
        $values = ['version_number' => 2, ...$row, 'id' => $id, ...$overrides];
        $values['storage_ref'] = $overrides['storage_ref'] ?? "originals/{$values['tenant_id']}/$id.pdf";

        return fn () => DB::table('document_versions')->insert($values);
    };

    expect(sqlRefusal($copy(['version_number' => 2])))->toBeNull()
        ->and(sqlRefusal($copy(['version_number' => 1])))->toBe(UNIQUE)
        ->and(sqlRefusal($copy(['version_number' => 2, 'tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal($copy(['version_number' => 2, 'storage_ref' => "originals/$b->tenant/$version.pdf"])))->toBe(CHECKED)
        ->and(sqlRefusal($copy(['version_number' => 2, 'sha256' => str_repeat('A', 64)])))->toBe(CHECKED)
        ->and(refusedUpdate('document_versions', ['sha256' => str_repeat('0', 64)], 'id', $version))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('document_versions')->where('id', $version)->delete()))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::statement('TRUNCATE document_versions CASCADE')))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => Domain::insert('documents', ['tenant_id' => $a->tenant, 'type_label_id' => $b->label, 'display_label' => 'Laudo'])))->toBe(CHECKED)
        // A title is the operator's type label, never free text.
        ->and(sqlRefusal(fn () => Domain::insert('documents', ['tenant_id' => $a->tenant, 'type_label_id' => $a->label, 'display_label' => 'Maria - HIV'])))->toBe(CHECKED)
        ->and(refusedUpdate('documents', ['display_label' => 'x'], 'id', $a->document))->toBe(RESTRICTED);
});

it('binds a request to an immutable version and a member of the same tenant', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $version = $a->version();
    $other = $b->version();
    $draft = (string) Str::uuid7();
    DB::table('document_versions')->insert(['id' => $draft, 'tenant_id' => $a->tenant, 'document_id' => $a->document,
        'version_number' => 9, 'storage_ref' => "originals/$a->tenant/$draft.pdf", 'sha256' => str_repeat('1', 64), 'size_bytes' => 1]);
    $insert = fn (array $overrides) => fn () => Domain::insert('signing_requests', [
        'tenant_id' => $a->tenant, 'document_version_id' => $version, 'signer_membership_id' => $a->membership,
        'purpose_code' => 'report_signature', 'policy' => 'icpbr-pades-rb', 'status' => 'open', ...$overrides,
    ]);

    expect(sqlRefusal($insert([])))->toBeNull()
        ->and(sqlRefusal($insert(['document_version_id' => $other])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['signer_membership_id' => $b->membership])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['document_version_id' => $draft])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['status' => 'closed'])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['policy' => 'none'])))->toBe(CHECKED);

    $request = $a->request($version);
    expect(refusedUpdate('signing_requests', ['signer_membership_id' => $b->membership], 'id', $request))->toBe(RESTRICTED)
        ->and(refusedUpdate('signing_requests', ['document_version_id' => $a->version()], 'id', $request))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('signing_requests')->where('id', $request)->delete()))->toBe(RESTRICTED);
    DB::table('signing_requests')->where('id', $request)->update(['status' => 'cancelled']);
    expect(refusedUpdate('signing_requests', ['status' => 'open'], 'id', $request))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => $a->attempt($request)))->toBe(CHECKED);
});

it('allows exactly the transitions of plan §10', function (): void {
    $allowed = [
        'preparing' => ['awaiting_consent', 'failed', 'expired', 'reconciliation_required', 'cancelled'],
        'awaiting_consent' => ['awaiting_signature', 'reconciliation_required', 'cancelled', 'expired'],
        'awaiting_signature' => ['cancelled', 'signing', 'reconciliation_required', 'expired'],
        'signing' => ['reconciliation_required', 'cancelled', 'expired', 'failed'],
        'reconciliation_required' => ['failed', 'cancelled'],
        // `signing -> signed` exists, but only through a published artifact (FinalizationSchemaTest): bare, it is refused.
        'failed' => [], 'cancelled' => [], 'expired' => [], 'signed' => [],
    ];
    $states = array_keys($allowed);
    $attempt = $this->a->attempt();
    $move = fn (string $to) => fn () => DB::update(
        'UPDATE signing_attempts SET status = ?, state_version = state_version + 1, integrity_hold = integrity_hold OR ?, '
        ."cancelled_at = CASE WHEN ? = 'cancelled' THEN clock_timestamp() ELSE cancelled_at END, "
        ."failure_code = CASE WHEN ? = 'failed' THEN coalesce(failure_code, 'refused') ELSE failure_code END WHERE id = ?",
        [$to, $to === 'reconciliation_required' ? 'true' : 'false', $to, $to, $attempt]);

    foreach ($states as $from) {
        // Placed in the state without the guard, to try every way out of it.
        DB::unprepared('ALTER TABLE signing_attempts DISABLE TRIGGER USER');
        DB::update('UPDATE signing_attempts SET status = ?, integrity_hold = ?, cancelled_at = CASE WHEN ? = \'cancelled\' THEN clock_timestamp() END WHERE id = ?',
            [$from, $from === 'reconciliation_required' ? 'true' : 'false', $from, $attempt]);
        DB::unprepared('ALTER TABLE signing_attempts ENABLE TRIGGER USER');
        foreach ($states as $to) {
            if ($to === $from) {
                continue;
            }
            expect(sqlRefusal($move($to)))->toBe(in_array($to, $allowed[$from], true) ? null : RESTRICTED, "$from to $to");
        }
    }
});

it('keeps an attempt bound, held and single', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $request = $a->request();
    expect(sqlRefusal(fn () => $a->attempt($request, ['status' => 'awaiting_consent'])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $a->attempt($request, ['tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal(fn () => $a->attempt($request, ['document_version_id' => $a->version()])))->toBe(FOREIGN)
        ->and(sqlRefusal(fn () => $a->attempt($request, ['restore_epoch' => 7])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $a->attempt($request, ['integrity_generation' => 7])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $a->attempt($request, ['origin' => 'http://system.example.test'])))->toBe(CHECKED);

    $attempt = $a->attempt($request);
    expect(sqlRefusal(fn () => $a->attempt($request)))->toBe(UNIQUE)
        ->and(refusedUpdate('signing_attempts', ['origin' => 'https://evil.example.test'], 'id', $attempt))->toBe(RESTRICTED)
        ->and(refusedUpdate('signing_attempts', ['expires_at' => Domain::in('1 day')], 'id', $attempt))->toBe(RESTRICTED)
        ->and(refusedUpdate('signing_attempts', ['status' => 'reconciliation_required', 'state_version' => 1], 'id', $attempt))->toBe(CHECKED)
        ->and(refusedUpdate('signing_attempts', ['status' => 'failed'], 'id', $attempt))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('signing_attempts')->where('id', $attempt)->delete()))->toBe(RESTRICTED);
    DB::table('signing_attempts')->where('id', $attempt)->update(['integrity_hold' => true]);
    expect(refusedUpdate('signing_attempts', ['integrity_hold' => false], 'id', $attempt))->toBe(RESTRICTED);
    // Held: it may still be cancelled or reconciled, never move towards a signature.
    foreach (['preparing' => 'awaiting_consent', 'awaiting_consent' => 'awaiting_signature'] as $from => $to) {
        expect(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe($from);
        $move = ['status' => $to, 'state_version' => DB::table('signing_attempts')->where('id', $attempt)->value('state_version') + 1];
        if ($to === 'awaiting_signature') {
            expect(refusedUpdate('signing_attempts', $move, 'id', $attempt))->toBe(RESTRICTED);
        } else {
            DB::table('signing_attempts')->where('id', $attempt)->update($move);
        }
    }
});

it('reserves one preparation per attempt, with the attempt binding and the version bytes', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $attempt = $a->attempt();
    $insert = fn (array $overrides) => fn () => DB::table('engine_preparations')->insert([...$a->reservation($attempt), ...$overrides]);

    // AC-34: another version with its own consistent bytes, or another request, of the same tenant. Only the composite
    // key to the attempt can refuse these.
    $other = DB::table('document_versions')->where('id', $a->version())->first();
    expect(sqlRefusal($insert(['document_version_id' => $other->id, 'storage_ref' => $other->storage_ref, 'document_sha256' => $other->sha256])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['signing_request_id' => $a->request()])))->toBe(FOREIGN);

    expect(sqlRefusal($insert(['tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['document_version_id' => $a->version()])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['document_sha256' => str_repeat('0', 64)])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['restore_epoch' => 1])))->toBe(FOREIGN)
        // One deadline for the attempt and its reservation, and one certificate.
        ->and(sqlRefusal($insert(['requested_expires_at' => Domain::in('1 hour')])))->toBe(CHECKED)
        ->and(sqlRefusal(function () use ($a, $attempt): void {
            DB::table('signing_attempts')->where('id', $attempt)->update(['certificate_sha256' => str_repeat('c', 64)]);
            DB::table('engine_preparations')->insert([...$a->reservation($attempt), 'certificate_sha256' => str_repeat('0', 64)]);
        }))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['engine_idempotency_key' => 'att-0'])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['request_state' => 'bound', 'preparation_id' => (string) Str::uuid()])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['request_material_enc' => null])))->toBe(CHECKED);

    $a->reserve($attempt);
    $at = fn (array $values) => refusedUpdate('engine_preparations', $values, 'attempt_id', $attempt);
    expect($at(['request_body_sha256' => str_repeat('b', 64)]))->toBe(RESTRICTED)
        ->and($at(['request_state' => 'bound']))->toBe(CHECKED)
        ->and($at(['preparation_id' => (string) Str::uuid()]))->toBe(CHECKED)
        ->and($at(['request_material_enc' => null]))->toBe(RESTRICTED)
        // The setting that the cleanup function uses does not open the door for an active attempt.
        ->and(sqlRefusal(function () use ($attempt): void {
            DB::select("SELECT set_config('signport.cleanup', 'request_material', true)");
            DB::table('engine_preparations')->where('attempt_id', $attempt)->update(['request_material_enc' => null]);
        }))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::select('SELECT signport_cleanup_request_material(?)', [$attempt])))->toBe(RESTRICTED);
    DB::table('engine_preparations')->where('attempt_id', $attempt)->update(['request_state' => 'bound', 'preparation_id' => (string) Str::uuid()]);
    expect($at(['preparation_id' => (string) Str::uuid()]))->toBe(RESTRICTED)
        ->and($at(['request_state' => 'reserved', 'preparation_id' => null]))->toBe(RESTRICTED);
    // Once abandoned, a reservation never becomes unresolved again.
    $abandoned = $a->attempt($a->request());
    $a->reserve($abandoned);
    DB::table('engine_preparations')->where('attempt_id', $abandoned)->update(['request_state' => 'historical']);
    expect(refusedUpdate('engine_preparations', ['request_state' => 'unresolved'], 'attempt_id', $abandoned))->toBe(RESTRICTED);
    DB::update("UPDATE signing_attempts SET status = 'failed', state_version = 1 WHERE id = ?", [$attempt]);
    DB::select('SELECT signport_cleanup_request_material(?)', [$attempt]);
    expect(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('request_material_enc'))->toBeNull()
        ->and(refusedUpdate('signing_attempts', ['failure_code' => 'x'], 'id', $attempt))->toBe(RESTRICTED);
});

it('records one consent per awaiting attempt, bound to its manifest', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $preparing = $a->attempt();
    $attempt = $a->prepared();
    $consent = fn (string $id, array $overrides = []) => fn () => Domain::insert('consents', [
        'tenant_id' => $a->tenant, 'attempt_id' => $id, 'restore_epoch' => 0, 'manifest_enc' => 'synthetic',
        'manifest_sha256' => str_repeat('e', 64), 'accepted_at' => Domain::in('0 seconds'), ...$overrides,
    ]);
    expect(sqlRefusal($consent($preparing)))->toBe(CHECKED)
        ->and(sqlRefusal($consent($attempt, ['tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal($consent($attempt, ['restore_epoch' => 3])))->toBe(FOREIGN)
        ->and(sqlRefusal($consent($attempt, ['manifest_enc' => null])))->toBe(CHECKED);

    // Bound, but the attempt shows no certificate.
    $blank = $a->attempt($a->request());
    $a->reserve($blank);
    DB::table('engine_preparations')->where('attempt_id', $blank)->update([
        'request_state' => 'bound', 'preparation_id' => (string) Str::uuid(), 'certificate_sha256' => str_repeat('c', 64),
    ]);
    DB::update("UPDATE signing_attempts SET status = 'awaiting_consent', state_version = 1 WHERE id = ?", [$blank]);
    expect(sqlRefusal($consent($blank)))->toBe(CHECKED)
        // Nor may the attempt later show another certificate than the one bound.
        ->and(refusedUpdate('signing_attempts', ['certificate_sha256' => str_repeat('0', 64)], 'id', $blank))->toBe(CHECKED);
    $unbound = $a->attempt($a->request());
    DB::update("UPDATE signing_attempts SET status = 'awaiting_consent', state_version = 1 WHERE id = ?", [$unbound]);
    expect(sqlRefusal($consent($unbound)))->toBe(CHECKED);

    // Only an attempt that awaits consent receives it, even when everything else is in place.
    $later = $a->prepared();
    DB::update("UPDATE signing_attempts SET status = 'awaiting_signature', state_version = 2 WHERE id = ?", [$later]);
    expect(sqlRefusal($consent($later)))->toBe(CHECKED);

    $consent($attempt)();
    $at = fn (array $values) => refusedUpdate('consents', $values, 'attempt_id', $attempt);
    expect(sqlRefusal($consent($attempt)))->toBe(UNIQUE)
        ->and($at(['manifest_sha256' => str_repeat('f', 64)]))->toBe(RESTRICTED)
        ->and($at(['manifest_enc' => 'replaced']))->toBe(RESTRICTED)
        ->and($at(['manifest_enc' => null]))->toBe(RESTRICTED)
        ->and(sqlRefusal(function () use ($attempt): void {
            DB::select("SELECT set_config('signport.cleanup', 'manifest', true)");
            DB::table('consents')->where('attempt_id', $attempt)->update(['manifest_enc' => null]);
        }))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::select('SELECT signport_cleanup_manifest(?)', [$attempt])))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('consents')->where('attempt_id', $attempt)->delete()))->toBe(RESTRICTED);
    DB::table('consents')->where('attempt_id', $attempt)->update(['withdrawn_at' => Domain::in('0 seconds')]);
    expect($at(['withdrawn_at' => null]))->toBe(RESTRICTED);
    DB::update("UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), state_version = 2 WHERE id = ?", [$attempt]);
    DB::select('SELECT signport_cleanup_manifest(?)', [$attempt]);
    $row = DB::table('consents')->where('attempt_id', $attempt)->first();
    expect($row->manifest_enc)->toBeNull()->and($row->manifest_sha256)->toBe(str_repeat('e', 64));
});

it('enforces the authorization record invariants', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $attempt = $a->consented();
    $insert = fn (array $overrides) => fn () => $a->authorize($attempt, $overrides);
    $other = Hub::generate();
    $pending = DB::table('authorization_signing_keys')->where('kid', $other)->first();

    expect(sqlRefusal($insert([])))->toBeNull()
        ->and(sqlRefusal($insert(['tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['restore_epoch' => 1])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['kid' => $other])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['signing_key_id' => $pending->id, 'kid' => $other])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['manifest_sha256' => str_repeat('0', 64)])))->toBe(FOREIGN)
        ->and(sqlRefusal($insert(['expires_at' => Domain::in('301 seconds')])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['not_before' => Domain::in('-400 seconds')])))->toBe(CHECKED)
        // Measured from issuance, not only from not_before.
        ->and(sqlRefusal($insert(['not_before' => Domain::in('100 seconds'), 'expires_at' => Domain::in('350 seconds')])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['status' => 'consumed', 'consumed_at' => Domain::in('0 seconds'), 'consume_request_id' => (string) Str::uuid()])))->toBe(CHECKED)
        ->and(sqlRefusal($insert(['consumed_at' => Domain::in('0 seconds')])))->toBe(CHECKED);

    $id = $a->authorize($attempt);
    $at = fn (array $values) => refusedUpdate('local_authorizations', $values, 'id', $id);
    $now = Domain::in('0 seconds');
    expect(sqlRefusal($insert([])))->toBe(UNIQUE)
        ->and($at(['claims_sha256' => str_repeat('0', 64)]))->toBe(RESTRICTED)
        ->and($at(['status' => 'consumed']))->toBe(CHECKED)
        ->and($at(['status' => 'consumed', 'consumed_at' => $now]))->toBe(CHECKED)
        ->and($at(['status' => 'revoked', 'revoked_at' => $now]))->toBe(CHECKED)
        ->and($at(['status' => 'expired']))->toBe(CHECKED)
        ->and($at(['sealed_response' => 'x']))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => DB::table('local_authorizations')->where('id', $id)->delete()))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::statement('TRUNCATE local_authorizations CASCADE')))->toBe(RESTRICTED);

    DB::table('local_authorizations')->where('id', $id)->update(['status' => 'consumed', 'consumed_at' => $now, 'consume_request_id' => (string) Str::uuid()]);
    expect($at(['status' => 'issued', 'consumed_at' => null, 'consume_request_id' => null]))->toBe(RESTRICTED)
        // Consumed still occupies the attempt: one signature, one authority.
        ->and(sqlRefusal($insert([])))->toBe(UNIQUE);
});

it('refuses to retire a key that an issued authorization depends on', function (): void {
    $this->a->authorize($this->a->consented());
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
    Hub::endVerification($this->kid);
    $retire = fn () => DB::update("UPDATE authorization_signing_keys SET status = 'retired', retired_at = clock_timestamp() WHERE kid = ?", [$this->kid]);
    expect(sqlRefusal($retire))->toBe(RESTRICTED);
    DB::table('local_authorizations')->update(['status' => 'expired', 'expired_at' => Domain::in('0 seconds')]);
    expect(sqlRefusal($retire))->toBeNull();
});

it('scopes idempotency records and keeps one active secret of each kind', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $hmac = Domain::insert('idempotency_hmac_keys', ['status' => 'active']);
    $sealing = Domain::insert('response_sealing_keys', ['status' => 'active']);
    $attempt = $a->consented();
    $authorization = $a->authorize($attempt, ['sealed_response' => 'sealed', 'sealed_response_key_id' => $sealing]);
    $record = fn (array $overrides = []) => fn () => Domain::insert('idempotency_records', [
        'scope' => 'issue', 'tenant_id' => $a->tenant, 'membership_id' => $a->membership, 'hmac_key_id' => $hmac,
        'key_hash' => str_repeat('1', 64), 'request_fingerprint' => str_repeat('2', 64), 'authorization_id' => $authorization,
        'expires_at' => Domain::in('1 day'), ...$overrides,
    ]);
    expect(sqlRefusal(fn () => Domain::insert('idempotency_hmac_keys', ['status' => 'active'])))->toBe(UNIQUE)
        ->and(sqlRefusal(fn () => Domain::insert('response_sealing_keys', ['status' => 'active'])))->toBe(UNIQUE)
        ->and(sqlRefusal($record(['membership_id' => $b->membership])))->toBe(FOREIGN)
        ->and(sqlRefusal($record(['tenant_id' => $b->tenant, 'membership_id' => $b->membership])))->toBe(FOREIGN);
    $record()();
    expect(sqlRefusal($record()))->toBe(UNIQUE)
        ->and(sqlRefusal($record(['scope' => 'revoke'])))->toBeNull()
        ->and(refusedUpdate('idempotency_records', ['request_fingerprint' => str_repeat('3', 64)], 'scope', 'issue'))->toBe(RESTRICTED)
        ->and(refusedUpdate('idempotency_hmac_keys', ['status' => 'destroyed'], 'id', $hmac))->toBe(RESTRICTED)
        ->and(refusedUpdate('response_sealing_keys', ['status' => 'destroyed'], 'id', $sealing))->toBe(RESTRICTED)
        ->and(refusedUpdate('local_authorizations', ['sealed_response' => 'other'], 'id', $authorization))->toBe(RESTRICTED)
        ->and(refusedUpdate('response_sealing_keys', ['status' => 'decrypt_only'], 'id', $sealing))->toBeNull();
});

it('never rewrites dispatches, observations, incidents or their evidence', function (): void {
    [$a, $b] = [$this->a, $this->b];
    $attempt = $a->attempt();
    $a->reserve($attempt);
    $otherAttempt = $b->attempt();
    $b->reserve($otherAttempt);
    $now = Domain::in('0 seconds');
    $dispatch = fn (array $overrides = []) => fn () => Domain::insert('engine_dispatches', [
        'tenant_id' => $a->tenant, 'attempt_id' => $attempt, 'seq' => 1, 'operation' => 'create', 'claimed_at' => $now,
        'deadline_at' => Domain::in('1 minute'), 'outcome' => 'pending', ...$overrides,
    ]);
    expect(sqlRefusal($dispatch(['tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal($dispatch(['outcome' => 'unknown', 'classified_at' => $now])))->toBe(CHECKED);
    $dispatch()();
    expect(sqlRefusal($dispatch(['seq' => 2])))->toBe(UNIQUE);
    DB::table('engine_dispatches')->update(['outcome' => 'unknown', 'classified_at' => $now]);
    expect(sqlRefusal(fn () => DB::table('engine_dispatches')->update(['outcome' => 'created'])))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('engine_dispatches')->delete()))->toBe(RESTRICTED);

    $observe = fn (string $tenant, string $id, int $seq, array $overrides = []) => Domain::insert('engine_observations', [
        'tenant_id' => $tenant, 'attempt_id' => $id, 'restore_epoch' => 0, 'request_seq' => $seq, 'response_seq' => $seq + 1,
        'outcome' => 'observed', 'observed_status' => 'prepared', 'observed_at' => '2001-01-01T00:00:00Z', ...$overrides,
    ]);
    $first = $observe($a->tenant, $attempt, 1);
    $second = $observe($a->tenant, $attempt, 5);
    $foreign = $observe($b->tenant, $otherAttempt, 7);
    $failed = $observe($a->tenant, $attempt, 9, ['outcome' => 'unavailable', 'observed_status' => null]);
    expect(sqlRefusal(fn () => $observe($b->tenant, $attempt, 11)))->toBe(FOREIGN)
        ->and(sqlRefusal(fn () => $observe($a->tenant, $attempt, 11, ['response_seq' => 11])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => DB::table('engine_observations')->where('id', $first)->update(['observed_status' => 'completed'])))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('engine_observations')->where('id', $second)->delete()))->toBe(RESTRICTED);

    $summary = fn (array $overrides = []) => fn () => DB::table('engine_observation_state_summary')->insert([
        'attempt_id' => $attempt, 'tenant_id' => $a->tenant, 'restore_epoch' => 0, 'state' => 'prepared',
        'earliest_response_seq' => 2, 'earliest_witness_id' => $first, 'latest_request_seq' => 5, 'latest_witness_id' => $second, ...$overrides,
    ]);
    expect(sqlRefusal($summary(['earliest_witness_id' => $foreign, 'earliest_response_seq' => 8])))->toBe(FOREIGN)
        ->and(sqlRefusal($summary(['latest_witness_id' => $failed, 'latest_request_seq' => 9])))->toBe(FOREIGN)
        ->and(sqlRefusal($summary(['state' => 'completed'])))->toBe(FOREIGN)
        ->and(sqlRefusal($summary(['earliest_response_seq' => 99])))->toBe(FOREIGN);
    $summary()();
    $forget = fn (array $values) => sqlRefusal(fn () => DB::table('engine_observation_state_summary')->update($values));
    expect($forget(['earliest_response_seq' => 6, 'earliest_witness_id' => $second]))->toBe(RESTRICTED)
        ->and($forget(['latest_request_seq' => 1, 'latest_witness_id' => $first]))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('engine_observation_state_summary')->delete()))->toBe(RESTRICTED);

    // A witness older than the retention window still cannot be pruned; an unreferenced one can.
    DB::unprepared('ALTER TABLE engine_observations DISABLE TRIGGER USER');
    DB::update("UPDATE engine_observations SET observed_at = clock_timestamp() - interval '31 days' WHERE tenant_id = ?", [$a->tenant]);
    DB::unprepared('ALTER TABLE engine_observations ENABLE TRIGGER USER');
    expect(sqlRefusal(fn () => DB::table('engine_observations')->where('id', $first)->delete()))->toBe(FOREIGN)
        ->and(sqlRefusal(fn () => DB::table('engine_observations')->where('id', $failed)->delete()))->toBeNull();

    $incident = fn (array $overrides = []) => Domain::insert('engine_integrity_incidents', [
        'incident_key' => str_repeat('9', 64), 'scope' => 'attempt', 'tenant_id' => $a->tenant, 'attempt_id' => $attempt,
        'kind' => 'binding_mismatch', 'status' => 'open', 'opened_integrity_generation' => 1, 'detected_at' => $now, ...$overrides,
    ]);
    expect(sqlRefusal(fn () => $incident(['tenant_id' => $b->tenant])))->toBe(FOREIGN)
        ->and(sqlRefusal(fn () => $incident(['tenant_id' => null])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $incident(['scope' => 'global'])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $incident(['status' => 'resolved'])))->toBe(CHECKED);
    $id = $incident();
    $global = $incident(['incident_key' => str_repeat('8', 64), 'scope' => 'global', 'tenant_id' => null, 'attempt_id' => null]);
    $evidence = fn (string $incidentId, ?string $observation, array $details = []) => fn () => Domain::insert('engine_incident_evidence', [
        'incident_id' => $incidentId, 'observation_id' => $observation, 'kind' => 'observation', 'recorded_at' => $now, 'details' => json_encode((object) $details),
    ]);
    $set = fn (string $incidentId, array $values) => sqlRefusal(fn () => DB::table('engine_integrity_incidents')->where('id', $incidentId)->update($values));
    expect(sqlRefusal(fn () => $incident()))->toBe(UNIQUE)
        ->and(sqlRefusal($evidence($id, $first)))->toBeNull()
        ->and(sqlRefusal($evidence($id, $foreign)))->toBe(CHECKED)
        ->and(sqlRefusal($evidence($global, $foreign)))->toBeNull()
        ->and(sqlRefusal($evidence($id, null, ['patient' => 'x'])))->toBe(CHECKED)
        ->and($set($id, ['attempt_id' => $otherAttempt, 'tenant_id' => $b->tenant]))->toBe(RESTRICTED)
        ->and($set($global, ['status' => 'cleared', 'cleared_at' => $now]))->toBe(RESTRICTED);
    $evidence($id, $first)();
    expect(sqlRefusal(fn () => DB::table('engine_incident_evidence')->delete()))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('engine_integrity_incidents')->where('id', $global)->delete()))->toBe(RESTRICTED);
    DB::table('engine_integrity_incidents')->where('id', $global)->update(['status' => 'resolved', 'resolved_at' => $now, 'resolution' => 'x']);
    expect($set($global, ['status' => 'open']))->toBe(RESTRICTED)
        ->and($set($global, ['status' => 'cleared', 'cleared_at' => $now]))->toBeNull();
});

it('keeps the audit log append-only, closed and stamped by the database', function (): void {
    $insert = fn (array $overrides = []) => Domain::insert('audit_events', [
        'occurred_at' => '2001-01-01T00:00:00Z', 'actor_type' => 'system', 'event_type' => 'key.generated',
        'target_type' => 'key', 'result' => 'success', ...$overrides,
    ]);
    $id = $insert();
    expect(DB::selectOne("SELECT occurred_at > clock_timestamp() - interval '1 minute' AS now FROM audit_events WHERE id = ?", [$id])->now)->toBeTrue()
        ->and(sqlRefusal(fn () => $insert(['event_type' => 'key.exported'])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $insert(['actor_type' => 'root'])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $insert(['details' => '{"claims":"x"}'])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => $insert(['details' => '[1]'])))->toBe(CHECKED)
        ->and(sqlRefusal(fn () => DB::table('audit_events')->update(['result' => 'refused'])))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::table('audit_events')->delete()))->toBe(RESTRICTED)
        ->and(sqlRefusal(fn () => DB::statement('TRUNCATE audit_events')))->toBe(RESTRICTED);
});

it('upgrades an installation that already holds the A2a schema', function (): void {
    // The rows of a working installation, put back into a database that only has the A2a migration.
    $rows = fn (string $table) => array_map(fn (object $row): array => (array) $row, DB::select("SELECT * FROM $table"));
    [$installation, $keys] = [$rows('installation'), $rows('authorization_signing_keys')];
    Artisan::call('db:wipe', ['--force' => true]);
    $first = 'database/migrations/2026_12_11_000001_create_installation_tables.php';
    expect(Artisan::call('migrate', ['--force' => true, '--path' => $first]))->toBe(0);
    DB::unprepared('ALTER TABLE authorization_signing_keys DISABLE TRIGGER USER');
    DB::table('installation')->insert($installation);
    DB::table('authorization_signing_keys')->insert($keys);
    DB::unprepared('ALTER TABLE authorization_signing_keys ENABLE TRIGGER USER');

    expect(Artisan::call('migrate', ['--force' => true]))->toBe(0)
        ->and($rows('installation'))->toBe($installation)
        ->and($rows('authorization_signing_keys'))->toBe($keys);
    // The upgraded installation keeps working with the same keyring.
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
    $domain = Domain::tenant('c');
    expect($domain->authorize($domain->consented()))->toBeString();
});
