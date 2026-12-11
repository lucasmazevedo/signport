<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Tests\Support\Postgres;

beforeEach(function (): void {
    // These tests create roles and drop tables. They fail, rather than skip, unless the database is
    // declared disposable, so a developer database is never touched by accident.
    if (getenv('SIGNPORT_TEST_PG_EPHEMERAL') !== '1') {
        $this->fail('set SIGNPORT_TEST_PG_EPHEMERAL=1 for a disposable PostgreSQL database');
    }
    $this->table = 'a1_probe_'.bin2hex(random_bytes(4));
    $this->admin = Postgres::connect();
    $this->admin->exec("CREATE TABLE {$this->table} (id int PRIMARY KEY, v int NOT NULL); INSERT INTO {$this->table} VALUES (1, 0), (2, 0)");
});

afterEach(function (): void {
    ($this->admin ?? null)?->exec("DROP TABLE IF EXISTS {$this->table}");
});

it('connects the framework to PostgreSQL 18 with uuidv7() and transaction_timeout', function (): void {
    expect(DB::selectOne('SHOW server_version_num')->server_version_num)->toStartWith('180')
        ->and(DB::selectOne('SELECT uuidv7()::text AS id')->id)->toMatch('/\A[0-9a-f]{8}-[0-9a-f]{4}-7/')
        ->and(DB::selectOne('SHOW transaction_timeout')->transaction_timeout)->toBe('0');
});

it('runs the migration repository against PostgreSQL', function (): void {
    $this->artisan('db:wipe', ['--force' => true])->assertExitCode(0);
    $this->artisan('migrate:status')->assertExitCode(1);
    $this->artisan('migrate', ['--force' => true])->assertExitCode(0);
    $this->artisan('migrate:status')->assertExitCode(0);
    $this->artisan('migrate', ['--force' => true])->assertExitCode(0);
});

it('reports the SQLSTATEs the lock order relies on', function (): void {
    $holder = Postgres::connect();
    $holder->exec('BEGIN');
    $holder->query("SELECT 1 FROM {$this->table} WHERE id = 1 FOR UPDATE");

    $waiter = Postgres::connect();
    $waiter->exec("SET lock_timeout = '100ms'");
    expect(Postgres::sqlState($waiter, "SELECT 1 FROM {$this->table} WHERE id = 1 FOR UPDATE"))->toBe('55P03');

    $statement = Postgres::connect();
    $statement->exec("SET statement_timeout = '100ms'");
    expect(Postgres::sqlState($statement, 'SELECT pg_sleep(5)'))->toBe('57014');

    $transaction = Postgres::connect();
    $transaction->exec("SET transaction_timeout = '100ms'; BEGIN");
    // The server raises SQLSTATE 25P04 and ends the session. pdo_pgsql cannot see that code: it reports
    // HY000 with the server's FATAL text. Decision code must treat it as a lost connection (plan §12.2).
    try {
        $transaction->query('SELECT pg_sleep(5)');
        $this->fail('the transaction timeout did not fire');
    } catch (PDOException $e) {
        expect($e->getCode())->toBe('HY000')->and($e->getMessage())->toContain('transaction timeout');
    }
    expect(Postgres::sqlState($transaction, 'SELECT 1'))->toBe('HY000');

    expect(Postgres::sqlState(Postgres::connect(), "INSERT INTO {$this->table} VALUES (2, 0)"))->toBe('23505');
    $holder->exec('ROLLBACK');
});

it('reports a serialization failure as 40001', function (): void {
    $first = Postgres::connect();
    $second = Postgres::connect();
    foreach ([$first, $second] as $connection) {
        $connection->exec('BEGIN ISOLATION LEVEL SERIALIZABLE');
        $connection->query("SELECT sum(v) FROM {$this->table}");
    }
    $first->exec("UPDATE {$this->table} SET v = 1 WHERE id = 1");
    $second->exec("UPDATE {$this->table} SET v = 1 WHERE id = 2");
    $first->exec('COMMIT');

    expect(Postgres::sqlState($second, 'COMMIT'))->toBe('40001');
});

it('reports a deadlock as 40P01 to exactly one side', function (): void {
    $parent = Postgres::connect();
    $parent->exec('BEGIN');
    $parent->query("SELECT 1 FROM {$this->table} WHERE id = 1 FOR UPDATE");

    $child = proc_open([PHP_BINARY, dirname(__DIR__).'/Support/deadlock-child.php', $this->table], [1 => ['pipe', 'w']], $pipes);
    expect(trim((string) fgets($pipes[1])))->toBe('locked');

    $deadline = hrtime(true) + 10_000_000_000;
    do {
        $waiting = (int) $this->admin->query('SELECT count(*) FROM pg_locks WHERE NOT granted')->fetchColumn();
        usleep(20_000);
    } while ($waiting === 0 && hrtime(true) < $deadline);

    $parentState = Postgres::sqlState($parent, "SELECT 1 FROM {$this->table} WHERE id = 2 FOR UPDATE") ?? 'none';
    $parent->exec('ROLLBACK');
    $childState = trim((string) fgets($pipes[1]));
    proc_close($child);

    expect([$parentState, $childState])->toContain('40P01', 'none');
});

it('confirms which control functions an unprivileged role can use', function (): void {
    $role = 'a1_probe_'.bin2hex(random_bytes(4));
    $password = bin2hex(random_bytes(16));
    $this->admin->exec("CREATE ROLE $role LOGIN PASSWORD '$password'");

    try {
        $probe = Postgres::connect($role, $password);
        // Continuity identity read at consume time (plan §12.2).
        foreach (['SELECT system_identifier FROM pg_control_system()', 'SELECT timeline_id FROM pg_control_checkpoint()', 'SELECT inet_server_addr()', 'SELECT pg_is_in_recovery()'] as $sql) {
            expect(Postgres::sqlState($probe, $sql))->toBeNull();
        }
        // Restore recovery needs elevated rights for these (plan §13.2).
        expect(Postgres::sqlState($probe, 'SELECT count(*) FROM pg_hba_file_rules'))->toBe('42501');
        $adminPid = (int) $this->admin->query('SELECT pg_backend_pid()')->fetchColumn();
        expect(Postgres::sqlState($probe, "SELECT pg_terminate_backend($adminPid)"))->toBe('42501');
    } finally {
        $probe = null;
        $this->admin->exec("DROP ROLE $role");
    }
});
