<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Database;

use App\Domain\Installation\RecoveryRefused;
use Illuminate\Database\Connection;
use PDO;
use PDOException;

final readonly class RestoreAdmission
{
    public const string RECOVERY_ROLE = 'signport_recovery';

    public function __construct(private Connection $owner, private Connection $runtime) {}

    /** Verifies the closed admission profile, terminates old clients and verifies fresh runtime admission fails. */
    public function probe(): void
    {
        $runtime = $this->runtimeRole();
        $owner = $this->requireOwner();
        $database = $this->owner->getDatabaseName();

        // Validate the full file, including its default rejection rule, rather than a permissive subset.
        $rules = $this->owner->select("SELECT type, database::text, user_name::text, auth_method, error, options::text,
                file_name = current_setting('hba_file') AS top_level
            FROM pg_hba_file_rules ORDER BY rule_number");
        if (count($rules) !== 2
            || ! $this->matches($rules[0], '{'.$database.'}', '{'.self::RECOVERY_ROLE.','.$owner.'}', 'scram-sha-256')
            || ! $this->matches($rules[1], '{all}', '{all}', 'reject')) {
            throw new RecoveryRefused('the closed recovery admission rules are required');
        }
        $this->requireLiteralRules($owner, $database);
        $this->probeLoadedRules($owner, $database);
        if ($this->owner->selectOne(
            "WITH RECURSIVE memberships(login, role) AS (
                SELECT oid, oid FROM pg_roles WHERE rolcanlogin AND rolname NOT IN (?, ?)
                UNION
                SELECT m.login, a.roleid FROM memberships m JOIN pg_auth_members a ON a.member = m.role
             )
             SELECT 1 FROM pg_roles r WHERE r.rolname NOT IN (?, ?) AND (
                (r.rolname = ? AND r.rolcanlogin) OR has_database_privilege(r.oid, current_database(), 'CONNECT')
                OR EXISTS (
                    SELECT 1 FROM memberships m JOIN pg_roles inherited ON inherited.oid = m.role
                    WHERE inherited.rolname IN (?, ?)
                        OR EXISTS (SELECT 1 FROM pg_tables t WHERE t.schemaname = 'public'
                            AND has_table_privilege(m.role, format('%I.%I', t.schemaname, t.tablename),
                                'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER'))
                )
             ) LIMIT 1",
            [$owner, self::RECOVERY_ROLE, $owner, self::RECOVERY_ROLE, $runtime, $owner, self::RECOVERY_ROLE],
        ) !== null) {
            throw new RecoveryRefused('a non-recovery role can log in or has a database CONNECT path');
        }

        if ($this->owner->selectOne('SELECT 1 FROM pg_prepared_xacts WHERE database = current_database()') !== null) {
            throw new RecoveryRefused('resolve prepared database transactions before recovery');
        }

        $this->owner->select('SELECT pg_terminate_backend(pid) FROM pg_stat_activity
            WHERE datname = current_database() AND pid <> pg_backend_pid()');
        $limit = hrtime(true) + 2_000_000_000;
        while ($this->owner->selectOne('SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
            AND pid <> pg_backend_pid() LIMIT 1') !== null) {
            if (hrtime(true) >= $limit) {
                throw new RecoveryRefused('database clients did not drain');
            }
            usleep(10_000);
        }

        $this->runtime->disconnect();
        try {
            $this->runtime->selectOne('SELECT 1');
        } catch (PDOException) {
            return;
        } finally {
            $this->runtime->disconnect();
        }
        throw new RecoveryRefused('a new connection with the configured runtime DSN succeeded');
    }

    public function requireOwner(bool $closed = true): string
    {
        $server = Row::of($this->owner->selectOne(
            "SELECT session_user AS login, pg_get_userbyid(datdba) AS owner, inet_client_addr() IS NULL AS socket,
                current_setting('listen_addresses') = '' AS closed, NOT pg_is_in_recovery() AS writable
             FROM pg_database WHERE datname = current_database()",
        ));
        $owner = self::name($server->string('owner'));
        if ($server->string('login') !== $owner || ! $server->bool('socket') || ! $server->bool('writable')
            || ($closed && ! $server->bool('closed')) || $owner === $this->runtimeRole() || $owner === self::RECOVERY_ROLE) {
            throw new RecoveryRefused('use the separate owner over the local socket of the recovery cluster');
        }
        self::name($this->owner->getDatabaseName());

        return $owner;
    }

    public function runtimeRole(): string
    {
        return self::name($this->runtime->getConfig('username'));
    }

    /**
     * Validate against the old verifier and the new one. A new salt alone does not rotate the password.
     *
     * @param  array{int, string, string}  $previous
     * @param  array{int, string, string}  $next
     */
    public function requireDifferentCredential(array $previous, array $next): void
    {
        if (! $this->matchesConfiguredCredential($previous)) {
            throw new RecoveryRefused('the configured old runtime password does not authenticate the existing SCRAM verifier');
        }
        if ($this->matchesConfiguredCredential($next)) {
            throw new RecoveryRefused('the new verifier authenticates the old runtime password');
        }
    }

    /** @param array{int, string, string} $verifier */
    public function matchesConfiguredCredential(array $verifier): bool
    {
        $password = $this->runtime->getConfig('password');

        return is_string($password) && preg_match('/\A[ -~]+\z/', $password) === 1
            && $this->matchesVerifier($password, ...$verifier);
    }

    private function matchesVerifier(#[\SensitiveParameter] string $password, int $rounds, string $salt, string $storedKey): bool
    {
        if ($rounds < 4096) {
            throw new RecoveryRefused('the verifier has too few SCRAM iterations');
        }
        $salted = hash_pbkdf2('sha256', $password, $salt, $rounds, 32, true);

        return hash_equals($storedKey, hash('sha256', hash_hmac('sha256', 'Client Key', $salted, true), true));
    }

    private function requireLiteralRules(string $owner, string $database): void
    {
        $file = Row::of($this->owner->selectOne(
            "SELECT pg_read_file(current_setting('hba_file'), 0, 65536) AS contents",
        ))->string('contents');
        $rules = [];
        foreach (preg_split('/\R/', $file) ?: [] as $line) {
            $body = trim(explode('#', $line, 2)[0]);
            if ($body !== '') {
                $rules[] = preg_split('/[ \t]+/', $body);
            }
        }
        if (strlen($file) >= 65536 || $rules !== [
            ['local', $database, self::RECOVERY_ROLE.','.$owner, 'scram-sha-256'],
            ['local', 'all', 'all', 'reject'],
        ]) {
            throw new RecoveryRefused('the recovery HBA must contain the two literal rules without external lists');
        }
    }

    private function probeLoadedRules(string $owner, string $database): void
    {
        $socket = $this->owner->getConfig('host');
        $port = $this->owner->getConfig('port');
        $password = $this->owner->getConfig('password');
        if (! is_string($socket) || preg_match('#\A/[^,;]*\z#', $socket) !== 1 || ! is_numeric($port)
            || (int) $port < 1 || (int) $port > 65535 || ! is_string($password) || $database === 'postgres'
            || $this->owner->selectOne("SELECT 1 FROM pg_database WHERE datname = 'postgres' AND datallowconn
                AND has_database_privilege(session_user, oid, 'CONNECT')") === null) {
            throw new RecoveryRefused('a separate maintenance database and socket owner credential are required');
        }

        $connect = static fn (string $name): PDO => new PDO(
            'pgsql:host='.$socket.';port='.(int) $port.';dbname='.$name, $owner, $password, [PDO::ATTR_TIMEOUT => 2],
        );
        $positive = $connect($database);
        // pg_stat_file exposes mtime at whole-second precision. Refuse a same-second reload.
        $loaded = $positive->query("SELECT (pg_stat_file(current_setting('hba_file'))).modification
            + interval '1 second' <= pg_conf_load_time()");
        $verified = $loaded !== false && $loaded->fetchColumn() === true;
        unset($loaded);
        unset($positive);
        if (! $verified) {
            throw new RecoveryRefused('the closed recovery admission file has not been loaded by PostgreSQL');
        }
        try {
            $negative = $connect('postgres');
            unset($negative);
        } catch (PDOException $error) {
            if (str_contains($error->getMessage(), 'pg_hba.conf rejects connection')) {
                return;
            }
            throw new RecoveryRefused('the live database admission denial could not be established');
        }
        throw new RecoveryRefused('the closed recovery admission file has not been loaded by PostgreSQL');
    }

    /** A new disposable runtime connection must reach the finished recovery with the newly delivered credential. */
    public function runtimeReopened(string $id, int $epoch): bool
    {
        $this->runtime->disconnect();
        $previous = getenv('PGREQUIREAUTH');
        if (! putenv('PGREQUIREAUTH=scram-sha-256')) {
            throw new RecoveryRefused('could not require SCRAM for the runtime reopen probe');
        }
        try {
            $row = $this->runtime->selectOne(
                "SELECT 1 FROM installation WHERE recovery_id = ? AND restore_epoch = ? AND service_state = 'serving'
                    AND session_user = ?",
                [$id, $epoch, $this->runtimeRole()],
            );
        } catch (PDOException) {
            return false;
        } finally {
            $this->runtime->disconnect();
            putenv($previous === false ? 'PGREQUIREAUTH' : 'PGREQUIREAUTH='.$previous);
        }
        if ($row === null) {
            throw new RecoveryRefused('the runtime DSN does not identify the finished installation');
        }

        return true;
    }

    public function allowRuntime(): void
    {
        $role = $this->runtimeRole();
        $database = self::name($this->owner->getDatabaseName());
        $this->owner->getPdo()->exec("GRANT CONNECT ON DATABASE \"$database\" TO \"$role\"");
        $this->owner->getPdo()->exec("ALTER ROLE \"$role\" LOGIN");
    }

    private static function name(mixed $value): string
    {
        if (! is_string($value) || preg_match('/\A[a-z_][a-z_0-9]{0,62}\z/', $value) !== 1
            || in_array($value, ['all', 'replication', 'sameuser', 'samerole', 'samegroup'], true)) {
            throw new RecoveryRefused('recovery database and role names must be simple PostgreSQL identifiers');
        }

        return $value;
    }

    private function matches(mixed $value, string $database, string $users, string $method): bool
    {
        $row = Row::of($value);

        return $row->bool('top_level') && $row->nullableString('error') === null && $row->nullableString('options') === null
            && $row->nullableString('type') === 'local' && $row->nullableString('database') === $database
            && $row->nullableString('user_name') === $users && $row->nullableString('auth_method') === $method;
    }
}
