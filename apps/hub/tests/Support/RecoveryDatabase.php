<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Infrastructure\Files\PrivateFiles;
use Illuminate\Support\Facades\DB;
use PDO;
use PDOException;
use RuntimeException;

/** An explicitly provisioned disposable cluster with an independent Unix socket and no TCP listener. */
final class RecoveryDatabase
{
    public const string ROLE = 'signport_recovery';

    public const string OWNER = 'signport_recovery_owner';

    public const string RUNTIME = 'signport_recovery_runtime';

    public const string DATABASE = 'signport_recovery_test';

    public const string INITIAL_PASSWORD = 'synthetic-a6b-before-restore';

    public const string ROTATED_PASSWORD = 'synthetic-a6b-after-restore';

    private string $socket;

    private string $ownerPassword;

    private PDO $maintenance;

    public readonly Hub $hub;

    public function __construct()
    {
        $socket = getenv('SIGNPORT_RECOVERY_TEST_SOCKET');
        $password = getenv('SIGNPORT_RECOVERY_TEST_PASSWORD');
        if (getenv('SIGNPORT_TEST_PG_EPHEMERAL') !== '1' || ! is_string($socket) || ! is_string($password) || $socket === '') {
            throw new RuntimeException('configure the dedicated ephemeral recovery socket and test owner credential');
        }
        $this->socket = $socket;
        $this->ownerPassword = $password;
        $this->maintenance = $this->connect('postgres');
        if ($this->maintenance->query("SELECT current_setting('listen_addresses')")->fetchColumn() !== '') {
            throw new RuntimeException('the disposable recovery server must have no TCP listener');
        }
        $this->maintenance->exec('DROP DATABASE IF EXISTS '.self::DATABASE.' WITH (FORCE)');
        $this->maintenance->exec('CREATE DATABASE '.self::DATABASE);
        foreach ([self::ROLE, self::RUNTIME] as $role) {
            $this->maintenance->exec("DROP ROLE IF EXISTS $role");
            $this->maintenance->exec("CREATE ROLE $role NOLOGIN");
        }
        $this->maintenance->exec('ALTER ROLE '.self::RUNTIME." LOGIN PASSWORD '".self::INITIAL_PASSWORD."'");
        $this->configureRecoveryConnections();
        $this->hub = Hub::initialized();
        Hub::must('signport:keys:generate');
        Hub::must('signport:keys:activate', ['kid' => DB::table('authorization_signing_keys')->value('kid')]);
        config()->set('signport.response_sealing_keyring_dir', $this->hub->path('sealing'));
        config()->set('signport.idempotency_hmac_keyring_dir', $this->hub->path('hmac'));
        $this->grantObjects();
    }

    public function verifier(string $password = self::ROTATED_PASSWORD): string
    {
        // PostgreSQL itself generates the synthetic verifier used by the recovery tests.
        $role = 'a6b_verifier_fixture';
        $this->maintenance->exec("CREATE ROLE $role NOLOGIN PASSWORD ".$this->maintenance->quote($password));
        try {
            $verifier = $this->maintenance->query("SELECT rolpassword FROM pg_authid WHERE rolname = '$role'")->fetchColumn();
            $path = $this->hub->path('runtime-verifier');
            app(PrivateFiles::class)->write($path, (string) $verifier);

            return $path;
        } finally {
            $this->maintenance->exec("DROP ROLE $role");
        }
    }

    public function sql(string $sql): void
    {
        $this->maintenance->exec($sql);
    }

    public function connect(string $database = self::DATABASE, string $role = self::OWNER, ?string $password = null): PDO
    {
        return new PDO('pgsql:host='.$this->socket.';dbname='.$database, $role, $password ?? $this->ownerPassword,
            [PDO::ATTR_TIMEOUT => 2]);
    }

    public function snapshot(): void
    {
        $this->disconnect();
        $this->maintenance->exec('DROP DATABASE IF EXISTS a6b_snapshot');
        $this->maintenance->exec('CREATE DATABASE a6b_snapshot TEMPLATE '.self::DATABASE);
    }

    public function restoreSnapshot(): void
    {
        $this->disconnect();
        $this->maintenance->exec('DROP DATABASE '.self::DATABASE.' WITH (FORCE)');
        $this->maintenance->exec('CREATE DATABASE '.self::DATABASE.' TEMPLATE a6b_snapshot');
        $this->closeRoles();
    }

    public function fence(bool $closeRoles = true, bool $reload = true): void
    {
        $this->disconnect();
        $this->writeAdmission([
            'local '.self::DATABASE.' '.self::ROLE.','.self::OWNER.' scram-sha-256',
            'local all all reject',
        ], $reload);
        if ($closeRoles) {
            $this->closeRoles();
        }
        config()->set('database.connections.pgsql.username', self::RUNTIME);
        config()->set('database.connections.pgsql.password', self::INITIAL_PASSWORD);
        DB::purge('pgsql');
    }

    public function normalAdmission(bool $scram = true): void
    {
        $this->writeAdmission([$scram ? 'local all all scram-sha-256' : 'local all all trust']);
    }

    public function targetOnlyNormalAdmission(): void
    {
        $this->writeAdmission([
            'local '.self::DATABASE.' '.self::OWNER.','.self::RUNTIME.' scram-sha-256',
            'local all all reject',
        ]);
    }

    public function indirectFence(): void
    {
        $this->fence(reload: false);
        $list = (string) $this->maintenance->query('SHOW hba_file')->fetchColumn().'.roles';
        $roles = $this->maintenance->quote(self::ROLE.' '.self::OWNER);
        $this->maintenance->exec("COPY (VALUES ($roles)) TO ".$this->maintenance->quote($list));
        $this->writeAdmission([
            'local '.self::DATABASE.' @'.basename($list).' scram-sha-256',
            'local all all reject',
        ], reload: false);
    }

    public function destroy(): void
    {
        $this->normalAdmission();
        $this->disconnect();
        $this->maintenance->exec('DROP DATABASE IF EXISTS a6b_snapshot WITH (FORCE)');
        $this->maintenance->exec('DROP DATABASE IF EXISTS '.self::DATABASE.' WITH (FORCE)');
        $this->hub->destroy();
    }

    private function configureRecoveryConnections(): void
    {
        $config = config('database.connections.pgsql');
        $config = [
            ...$config,
            'host' => $this->socket,
            'port' => '5432',
            'database' => self::DATABASE,
            'username' => self::OWNER,
            'password' => $this->ownerPassword,
        ];
        config()->set('database.connections.pgsql', $config);
        config()->set('database.connections.recovery', $config);
        $this->disconnect();
    }

    private function grantObjects(): void
    {
        DB::unprepared('GRANT USAGE ON SCHEMA public TO '.self::ROLE.', '.self::RUNTIME);
        DB::unprepared('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO '.self::ROLE.', '.self::RUNTIME);
        DB::unprepared('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO '.self::ROLE.', '.self::RUNTIME);
    }

    private function closeRoles(): void
    {
        $this->maintenance->exec('ALTER ROLE '.self::RUNTIME.' NOLOGIN');
        $this->maintenance->exec('REVOKE CONNECT ON DATABASE '.self::DATABASE.' FROM PUBLIC, '.self::RUNTIME);
        $this->maintenance->exec('GRANT CONNECT ON DATABASE '.self::DATABASE.' TO '.self::ROLE);
    }

    /** @param list<string> $rules */
    private function writeAdmission(array $rules, bool $reload = true): void
    {
        $path = $this->maintenance->query('SHOW hba_file')->fetchColumn();
        $values = implode('), (', array_map($this->maintenance->quote(...), $rules));
        $this->maintenance->exec("COPY (VALUES ($values)) TO ".$this->maintenance->quote((string) $path));
        if (! $reload) {
            return;
        }
        if (count($rules) === 2 && str_contains($rules[0], self::ROLE.',')) {
            $this->maintenance->exec('SELECT pg_sleep(1.05)');
        }
        $this->maintenance->exec('SELECT pg_reload_conf()');
        $limit = hrtime(true) + 3_000_000_000;
        do {
            try {
                $test = $this->connect('postgres');
                $admitted = true;
                unset($test);
            } catch (PDOException) {
                $admitted = false;
            }
            if ($admitted === (count($rules) === 1)) {
                return;
            }
            usleep(10_000);
        } while (hrtime(true) < $limit);
        throw new RuntimeException('the test cluster did not load the admission rules');
    }

    private function disconnect(): void
    {
        DB::purge('pgsql');
        DB::purge('recovery');
    }
}
