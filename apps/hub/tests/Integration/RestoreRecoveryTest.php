<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Files\Checkpoints;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\RecoveryDatabase;
use Tests\Support\TransportFixture;

beforeEach(function (): void {
    $this->recovery = new RecoveryDatabase;
});

afterEach(function (): void {
    $this->recovery->destroy();
});

/** @param array<string, string|bool> $arguments */
function recoveryCommand(array $arguments, int $expected = 0): string
{
    $result = Artisan::call('signport:recover-after-restore', $arguments);
    $output = trim(Artisan::output());
    expect($result)->toBe($expected, $output);

    return $output;
}

/** @return array<string, string|bool> */
function newRecovery(string $verifier): array
{
    return ['--begin' => true, '--new' => true, '--source' => 'snapshot', '--runtime-verifier-file' => $verifier];
}

function consumeFixture(string $id): void
{
    DB::update("UPDATE local_authorizations SET status = 'consumed', consumed_at = clock_timestamp(),
        consume_request_id = ?, sealed_response = NULL, sealed_response_key_id = NULL WHERE id = ?",
        [(string) Str::uuid(), $id],
    );
}

it('fences a restored authorization and a previously used attempt even when its authorization was absent in the snapshot', function (): void {
    $cluster = $this->recovery;
    $tenant = Domain::tenant('restore');
    $captured = $tenant->consented();
    $without = $tenant->consented();
    $pending = $tenant->attempt();
    $tenant->reserve($pending);
    $dispatch = Domain::insert('engine_dispatches', [
        'tenant_id' => $tenant->tenant, 'attempt_id' => $pending, 'seq' => 1, 'operation' => 'create',
        'claimed_at' => Domain::in('0 seconds'), 'deadline_at' => Domain::in('30 seconds'), 'outcome' => 'pending',
    ]);
    $sealing = Domain::insert('response_sealing_keys', ['status' => 'active']);
    $hmac = Domain::insert('idempotency_hmac_keys', ['status' => 'active']);
    $auth = $tenant->authorize($captured, ['sealed_response' => 'synthetic', 'sealed_response_key_id' => $sealing]);
    Domain::insert('idempotency_records', [
        'scope' => 'issue', 'tenant_id' => $tenant->tenant, 'membership_id' => $tenant->membership,
        'hmac_key_id' => $hmac, 'key_hash' => str_repeat('a', 64), 'request_fingerprint' => str_repeat('b', 64),
        'expires_at' => Domain::in('2 hours'),
    ]);
    DB::table('sessions')->insert(['id' => 'synthetic', 'payload' => 'synthetic', 'last_activity' => 0]);
    DB::table('cache')->insert(['key' => 'synthetic', 'value' => 'synthetic', 'expiration' => 0]);
    DB::table('cache_locks')->insert(['key' => 'synthetic', 'owner' => 'synthetic', 'expiration' => 0]);
    DB::insert("WITH u AS (INSERT INTO users (email, password, display_name, status) VALUES ('restore@example.test', 'x', 'Restore', 'active') RETURNING id)
        INSERT INTO account_tokens (user_id, purpose, token_hash, expires_at) SELECT id, 'password_reset', sha256('synthetic'), now() + interval '1 hour' FROM u");

    $cluster->snapshot();
    consumeFixture($auth);
    consumeFixture($tenant->authorize($without));
    $pool = $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::INITIAL_PASSWORD);
    $cluster->fence();
    $cluster->restoreSnapshot();
    expect(fn () => $pool->query('SELECT 1'))->toThrow(PDOException::class);
    expect(fn () => $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::INITIAL_PASSWORD))
        ->toThrow(PDOException::class);

    $before = DB::connection('recovery');
    expect($before->table('local_authorizations')->where('id', $auth)->value('status'))->toBe('issued')
        ->and($before->table('local_authorizations')->where('attempt_id', $without)->count())->toBe(0)
        ->and($before->table('signing_attempts')->where('id', $without)->value('status'))->toBe('awaiting_signature');

    $id = recoveryCommand(newRecovery($cluster->verifier()));
    // A link issued after the restored ones were spent (an outbox worker left running) does not hold recovery back.
    DB::connection('recovery')->insert("INSERT INTO account_tokens (user_id, purpose, token_hash, expires_at)
        SELECT id, 'password_reset', sha256('issued during recovery'), now() + interval '1 hour' FROM users WHERE email = 'restore@example.test'");
    recoveryCommand(['--finish' => $id]);
    recoveryCommand(['--finish' => $id]);
    expect(fn () => $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::INITIAL_PASSWORD))
        ->toThrow(PDOException::class);
    $owner = DB::connection('recovery');
    expect((int) $owner->table('account_tokens')->whereNull('used_at')->count())->toBe(1)
        ->and($owner->table('local_authorizations')->where('id', $auth)->value('revocation_reason'))->toBe('restore_recovery')
        ->and($owner->table('local_authorizations')->where('id', $auth)->value('sealed_response'))->toBeNull()
        ->and((int) $owner->table('signing_attempts')->where('status', 'reconciliation_required')->where('integrity_hold', true)->count())->toBe(3)
        ->and($owner->table('engine_dispatches')->where('id', $dispatch)->value('outcome'))->toBe('unknown')
        ->and($owner->table('engine_dispatches')->where('id', $dispatch)->value('classified_at'))->not->toBeNull()
        ->and($owner->table('engine_preparations')->where('attempt_id', $pending)->value('request_state'))->toBe('historical')
        ->and((int) $owner->table('signing_requests')->where('status', 'open')->count())->toBe(3);
    expect(fn () => $owner->update("UPDATE local_authorizations SET status = 'consumed' WHERE id = ?", [$auth]))
        ->toThrow(PDOException::class);

    expect(recoveryCommand(['--reopen' => $id], 1))->toContain('pending verification');
    recoveryCommand(['--reopen' => $id], 1);
    $cluster->normalAdmission();
    expect(fn () => $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::INITIAL_PASSWORD))
        ->toThrow(PDOException::class);
    $reconnected = $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::ROTATED_PASSWORD);
    expect($reconnected->query('SELECT service_state FROM installation')->fetchColumn())->toBe('serving');
    unset($reconnected);
    config()->set('database.connections.pgsql.password', RecoveryDatabase::ROTATED_PASSWORD);
    DB::purge('pgsql');
    recoveryCommand(['--reopen' => $id]);
    recoveryCommand(['--reopen' => $id]);

    // A7b: after the restore, a pass dispatches no historical reservation and revives nothing.
    $engine = TransportFixture::fresh();
    Dispatch::point($engine->url());
    Hub::must('signport:reconcile');
    expect(Artisan::output())->toContain('creates: 0')->toContain('deletes: 0')->toContain('observations: 0')->toContain('held: 3')
        ->and($engine->log())->toBe([])
        ->and(DB::table('signing_attempts')->where('status', 'reconciliation_required')->where('integrity_hold', true)->count())->toBe(3);

    $cluster->fence();
    $cluster->restoreSnapshot();
    config()->set('database.connections.pgsql.password', RecoveryDatabase::ROTATED_PASSWORD);
    DB::purge('pgsql');
    recoveryCommand(['--begin' => true, '--resume' => $id], 1);
    $again = recoveryCommand(newRecovery($cluster->verifier('another-synthetic-runtime-password')));
    expect($again)->not->toBe($id)
        ->and(DB::connection('recovery')->table('installation')->value('restore_epoch'))->toBe(2)
        ->and(DB::connection('recovery')->table('engine_dispatches')->where('id', $dispatch)->value('outcome'))->toBe('unknown');
});

it('refuses an unfenced role or database grant before opening a recovery', function (): void {
    $cluster = $this->recovery;
    $cluster->fence(closeRoles: false);
    $args = newRecovery($cluster->verifier());
    expect(recoveryCommand($args, 1))->toContain('CONNECT path');
    $cluster->fence();
    $database = RecoveryDatabase::DATABASE;
    $cluster->sql("GRANT CONNECT ON DATABASE $database TO PUBLIC");
    expect(recoveryCommand($args, 1))->toContain('CONNECT path');
    $cluster->sql("REVOKE CONNECT ON DATABASE $database FROM PUBLIC");
    $cluster->sql('CREATE ROLE a6b_connect_group; CREATE ROLE a6b_intermediate; CREATE ROLE a6b_writer LOGIN');
    try {
        $cluster->sql("GRANT CONNECT ON DATABASE $database TO a6b_connect_group;
            GRANT a6b_connect_group TO a6b_intermediate WITH INHERIT FALSE; GRANT a6b_intermediate TO a6b_writer");
        expect(recoveryCommand($args, 1))->toContain('CONNECT path');
        expect(DB::connection('recovery')->table('recovery_steps')->count())->toBe(0);
    } finally {
        $cluster->sql("REVOKE CONNECT ON DATABASE $database FROM a6b_connect_group; DROP ROLE a6b_writer, a6b_intermediate, a6b_connect_group");
    }
});

it('resumes committed steps without erasing evidence and repairs a finish interrupted before the journal write', function (): void {
    $cluster = $this->recovery;
    $cluster->fence();
    $verifier = $cluster->verifier();
    $abort = new class implements Checkpoints
    {
        public string $point = 'restore:committed:4';

        public function reached(string $point): void
        {
            if ($point === $this->point) {
                throw new RuntimeException('synthetic interruption');
            }
        }
    };
    app()->instance(Checkpoints::class, $abort);
    expect(fn () => recoveryCommand(newRecovery($verifier)))->toThrow(RuntimeException::class, 'synthetic interruption');
    $id = DB::connection('recovery')->table('installation')->value('recovery_id');
    expect(DB::connection('recovery')->table('recovery_steps')->where('recovery_id', $id)->count())->toBe(4);
    recoveryCommand(['--finish' => $id], 1);
    recoveryCommand(['--reopen' => $id], 1);

    $abort->point = 'restore:committed:7';
    recoveryCommand(['--begin' => true, '--resume' => $id, '--runtime-verifier-file' => $verifier]);
    expect(fn () => recoveryCommand(['--finish' => $id]))->toThrow(RuntimeException::class, 'synthetic interruption');
    expect(DB::connection('recovery')->table('installation')->value('service_state'))->toBe('serving');
    recoveryCommand(['--reopen' => $id], 1);
    expect(fn () => $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::ROTATED_PASSWORD))
        ->toThrow(PDOException::class);
    $abort->point = '';
    recoveryCommand(['--finish' => $id]);
    expect(recoveryCommand(['--reopen' => $id], 1))->toContain('pending verification');
    $cluster->normalAdmission();
    config()->set('database.connections.pgsql.password', RecoveryDatabase::ROTATED_PASSWORD);
    DB::purge('pgsql');
    recoveryCommand(['--reopen' => $id]);
});

it('refuses finish if a stale dispatch is pending or a rotated secret is unavailable', function (): void {
    $cluster = $this->recovery;
    $tenant = Domain::tenant('stale');
    $attempt = $tenant->attempt();
    $tenant->reserve($attempt);
    $cluster->fence();
    $id = recoveryCommand(newRecovery($cluster->verifier()));
    $owner = DB::connection('recovery');
    $owner->table('engine_dispatches')->insert([
        'id' => (string) Str::uuid(), 'tenant_id' => $tenant->tenant, 'attempt_id' => $attempt,
        'seq' => 1, 'operation' => 'create', 'outcome' => 'pending',
        'claimed_at' => '2026-12-12T00:00:00Z', 'deadline_at' => '2026-12-12T00:00:10Z',
    ]);
    expect(recoveryCommand(['--finish' => $id], 1))->toContain('still needs reconciliation');
    $owner->update("UPDATE engine_dispatches SET outcome = 'unknown', classified_at = clock_timestamp()");
    $file = $cluster->hub->path("sealing/sealing-$id.bin");
    rename($file, "$file.damaged");
    expect(recoveryCommand(['--finish' => $id], 1))->toContain('does not exist');
    expect($owner->table('installation')->value('service_state'))->toBe('recovering');
});

it('refuses a correct on-disk HBA file that PostgreSQL has not loaded', function (): void {
    $cluster = $this->recovery;
    $cluster->targetOnlyNormalAdmission();
    $cluster->fence(reload: false);
    expect(recoveryCommand(newRecovery($cluster->verifier()), 1))->toContain('has not been loaded');
    expect(DB::connection('recovery')->table('recovery_steps')->count())->toBe(0);
});

it('requires the actual previous password and refuses a new salt for the same worker password', function (): void {
    $cluster = $this->recovery;
    $cluster->fence();
    config()->set('database.connections.pgsql.password', 'synthetic-stale-cli-password');
    DB::purge('pgsql');
    expect(recoveryCommand(newRecovery($cluster->verifier(RecoveryDatabase::INITIAL_PASSWORD)), 1))
        ->toContain('does not authenticate the existing SCRAM verifier');
    $id = DB::connection('recovery')->table('installation')->value('recovery_id');
    config()->set('database.connections.pgsql.password', RecoveryDatabase::INITIAL_PASSWORD);
    DB::purge('pgsql');
    $resume = ['--begin' => true, '--resume' => $id];
    expect(recoveryCommand($resume + ['--runtime-verifier-file' => $cluster->verifier(RecoveryDatabase::INITIAL_PASSWORD)], 1))
        ->toContain('authenticates the old runtime password');
    recoveryCommand($resume + ['--runtime-verifier-file' => $cluster->verifier()]);
    recoveryCommand(['--finish' => $id]);
});

it('refuses to resume an in-recovery snapshot behind its own journal', function (): void {
    $cluster = $this->recovery;
    $cluster->fence();
    $verifier = $cluster->verifier();
    $checkpoint = new class implements Checkpoints
    {
        public bool $stop = true;

        public function reached(string $point): void
        {
            if ($this->stop && $point === 'restore:committed:1') {
                throw new RuntimeException('synthetic interruption');
            }
        }
    };
    app()->instance(Checkpoints::class, $checkpoint);
    expect(fn () => recoveryCommand(newRecovery($verifier)))->toThrow(RuntimeException::class, 'synthetic interruption');
    $id = DB::connection('recovery')->table('installation')->value('recovery_id');
    $cluster->snapshot();
    $checkpoint->stop = false;
    $resume = ['--begin' => true, '--resume' => $id];
    recoveryCommand($resume + ['--runtime-verifier-file' => $verifier]);
    $cluster->restoreSnapshot();
    expect(recoveryCommand($resume, 1))->toContain('restored behind its journal');
    config()->set('database.connections.pgsql.password', RecoveryDatabase::ROTATED_PASSWORD);
    DB::purge('pgsql');
    expect(recoveryCommand(newRecovery($cluster->verifier('new-password-after-interrupted-restore'))))->not->toBe($id);
});

it('drains a surviving runtime backend before it opens recovery', function (): void {
    $cluster = $this->recovery;
    $pool = $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::INITIAL_PASSWORD);
    expect($pool->query('SELECT 1')->fetchColumn())->toBe(1);
    $cluster->fence();
    expect($pool->query('SELECT 1')->fetchColumn())->toBe(1);
    recoveryCommand(newRecovery($cluster->verifier()));
    expect(fn () => $pool->query('SELECT 1'))->toThrow(PDOException::class)
        ->and(fn () => $cluster->connect(RecoveryDatabase::DATABASE, RecoveryDatabase::RUNTIME, RecoveryDatabase::INITIAL_PASSWORD))
        ->toThrow(PDOException::class);
});

it('checks the real SCRAM authentication on reopen and resumes after committing the role grant', function (): void {
    $cluster = $this->recovery;
    $cluster->fence();
    $id = recoveryCommand(newRecovery($cluster->verifier()));
    recoveryCommand(['--finish' => $id]);
    $checkpoint = new class implements Checkpoints
    {
        public function reached(string $point): void
        {
            if ($point === 'restore:committed:8') {
                throw new RuntimeException('synthetic interruption');
            }
        }
    };
    app()->instance(Checkpoints::class, $checkpoint);
    expect(fn () => recoveryCommand(['--reopen' => $id]))->toThrow(RuntimeException::class, 'synthetic interruption');
    $cluster->normalAdmission(scram: false);
    expect(recoveryCommand(['--reopen' => $id], 1))->toContain('pending verification');
    config()->set('database.connections.pgsql.password', RecoveryDatabase::ROTATED_PASSWORD);
    DB::purge('pgsql');
    expect(recoveryCommand(['--reopen' => $id], 1))->toContain('pending verification');
    $cluster->normalAdmission();
    recoveryCommand(['--reopen' => $id]);
});

it('replays only the uncommitted steps after an interrupted recovery', function (int $step): void {
    $cluster = $this->recovery;
    $cluster->fence();
    $verifier = $cluster->verifier();
    $checkpoint = new class($step) implements Checkpoints
    {
        public bool $stop = true;

        public function __construct(private readonly int $step) {}

        public function reached(string $point): void
        {
            if ($this->stop && $point === 'restore:committed:'.$this->step) {
                throw new RuntimeException('synthetic interruption');
            }
        }
    };
    app()->instance(Checkpoints::class, $checkpoint);
    expect(fn () => recoveryCommand(newRecovery($verifier)))->toThrow(RuntimeException::class, 'synthetic interruption');
    $owner = DB::connection('recovery');
    $id = $owner->table('installation')->value('recovery_id');
    expect($owner->table('recovery_steps')->count())->toBe($step);
    $committed = $owner->table('recovery_steps')->orderBy('step')->pluck('completed_at')->all();
    $checkpoint->stop = false;
    recoveryCommand(['--begin' => true, '--resume' => $id, '--runtime-verifier-file' => $verifier]);
    expect(array_slice($owner->table('recovery_steps')->orderBy('step')->pluck('completed_at')->all(), 0, $step))->toBe($committed);
    recoveryCommand(['--finish' => $id]);
})->with([2, 3, 5]);

it('materializes every stale attempt state and preserves terminal attempts', function (): void {
    $cluster = $this->recovery;
    $tenant = Domain::tenant('states');
    $preparing = $tenant->attempt();
    $tenant->reserve($preparing);
    $consent = $tenant->prepared();
    $signature = $tenant->consented();
    $signing = $tenant->consented();
    $reconciliation = $tenant->attempt();
    $expired = $tenant->attempt();
    DB::update("UPDATE signing_attempts SET status = 'signing', state_version = state_version + 1 WHERE id = ?", [$signing]);
    DB::update("UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, state_version = state_version + 1 WHERE id = ?", [$reconciliation]);
    DB::update("UPDATE signing_attempts SET status = 'expired', state_version = state_version + 1 WHERE id = ?", [$expired]);
    $delete = Domain::insert('engine_dispatches', [
        'tenant_id' => $tenant->tenant, 'attempt_id' => $consent, 'seq' => 1, 'operation' => 'delete',
        'claimed_at' => Domain::in('0 seconds'), 'deadline_at' => Domain::in('30 seconds'), 'outcome' => 'pending',
    ]);
    $cluster->fence();
    $id = recoveryCommand(newRecovery($cluster->verifier()));
    $db = DB::connection('recovery');
    $rows = $db->table('signing_attempts')->whereIn('id', [$preparing, $consent, $signature, $signing, $reconciliation])
        ->where('status', 'reconciliation_required')->where('integrity_hold', true)->count();
    expect($rows)->toBe(5)
        ->and($db->table('signing_attempts')->where('id', $expired)->value('status'))->toBe('expired')
        ->and($db->table('engine_dispatches')->where('id', $delete)->value('outcome'))->toBe('unknown');
    recoveryCommand(['--finish' => $id]);
});

it('reapplies newer tombstones and quarantines keys generated beyond the snapshot when the keyring was preserved', function (): void {
    $cluster = $this->recovery;
    $kid = DB::table('authorization_signing_keys')->value('kid');
    $cluster->snapshot();
    Hub::must('signport:keys:revoke', ['kid' => $kid, '--reason' => 'compromise', '--force' => true]);
    $unknown = Hub::generate();
    $cluster->fence();
    $cluster->restoreSnapshot();
    $id = recoveryCommand(newRecovery($cluster->verifier()) + ['--preserved-keyring' => true]);
    $owner = DB::connection('recovery');
    expect($owner->table('authorization_signing_keys')->where('kid', $kid)->value('status'))->toBe('revoked')
        ->and($owner->table('authorization_signing_keys')->where('kid', $unknown)->count())->toBe(0)
        ->and(is_file($cluster->hub->keyring("revoked/$unknown")))->toBeTrue()
        ->and(is_file($cluster->hub->keyring("keys/$unknown.pem")))->toBeFalse();
    recoveryCommand(['--finish' => $id]);
});

it('refuses a top-level HBA rule with an externally mutable role list', function (): void {
    $cluster = $this->recovery;
    $cluster->indirectFence();
    expect(recoveryCommand(newRecovery($cluster->verifier()), 1))->toContain('literal rules');
    expect(DB::connection('recovery')->table('recovery_steps')->count())->toBe(0);
});
