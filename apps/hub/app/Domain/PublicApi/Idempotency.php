<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\Documents\ApplicationIdentity;
use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Closure;
use Illuminate\Database\Connection;
use LogicException;
use RuntimeException;

/**
 * Idempotency of the public API (amendment A1), inside the transaction of the operation: the record is committed with
 * what it created, so a crash leaves both or neither. A second call with a key that is still running is refused at
 * once (never made to wait), and a key older than its window is used again.
 */
final readonly class Idempotency
{
    private const int WINDOW_SECONDS = 86400;

    public function __construct(private Connection $database) {}

    /**
     * For work that spans transactions (an upload): marks the key as running for its whole length, so that a second call
     * is refused at once. It is a session advisory lock and nothing else: no row is locked and no transaction is open
     * while the work runs, and the lock ends with the process that holds it. It needs one database session per request
     * (no transaction-pooling proxy). claim() in the final transaction stays the authority against duplicates.
     *
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     *
     * @throws DomainRefused conflict while another call with the key runs
     */
    public function whileRunning(ApplicationIdentity $who, string $operation, string $key, Closure $work): mixed
    {
        $lock = self::lockName($who, $operation, $key);
        if (! Row::of($this->database->selectOne('SELECT pg_try_advisory_lock(hashtextextended(?, 0)) AS got', [$lock]))->bool('got')) {
            throw DomainRefused::conflict('a request with this idempotency key is still running');
        }
        try {
            return $work();
        } finally {
            if (! Row::of($this->database->selectOne('SELECT pg_advisory_unlock(hashtextextended(?, 0)) AS done', [$lock]))->bool('done')) {
                // The session changed under the request (reconnection or pooler). claim() still refused duplicates.
                report(new RuntimeException('the idempotency running mark was lost before its release'));
            }
        }
    }

    /**
     * @return array<string, mixed>|null the stored answer of a repeat, or null when this call is the first
     *
     * @throws DomainRefused conflict while the first call runs, idempotencyConflict for other content
     */
    public function claim(ApplicationIdentity $who, string $operation, string $key, string $contentHmac): ?array
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('idempotency is claimed in the transaction of the operation');
        }
        $lock = self::lockName($who, $operation, $key);
        if (! Row::of($this->database->selectOne('SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0)) AS got', [$lock]))->bool('got')) {
            throw DomainRefused::conflict('a request with this idempotency key is still running');
        }
        $scope = [$who->tenantId, $who->applicationId, $operation, $key];
        $where = 'tenant_id = ? AND application_id = ? AND operation = ? AND idempotency_key = ?';
        $this->database->delete("DELETE FROM api_idempotency_records WHERE $where AND expires_at <= clock_timestamp()", $scope);
        $found = $this->database->selectOne("SELECT encode(content_hmac, 'hex') AS content, response FROM api_idempotency_records WHERE $where", $scope);
        if ($found === null) {
            return null;
        }
        $row = Row::of($found);
        if (! hash_equals($row->string('content'), $contentHmac)) {
            throw DomainRefused::idempotencyConflict();
        }
        /** @var array<string, mixed> $response */
        $response = json_decode($row->string('response'), true, 8, JSON_THROW_ON_ERROR);

        return $response;
    }

    private static function lockName(ApplicationIdentity $who, string $operation, string $key): string
    {
        return implode('|', ['api-idempotency', $who->tenantId, $who->applicationId, $operation, $key]);
    }

    /** @param array<string, mixed> $response the stable result only: never a token, a link or an address */
    public function store(ApplicationIdentity $who, string $operation, string $key, string $contentHmac, array $response): void
    {
        $this->database->insert(
            'INSERT INTO api_idempotency_records (tenant_id, application_id, operation, idempotency_key, content_hmac, response, expires_at) '
            ."VALUES (?, ?, ?, ?, decode(?, 'hex'), ?::jsonb, clock_timestamp() + make_interval(secs => ?))",
            [$who->tenantId, $who->applicationId, $operation, $key, $contentHmac, json_encode($response, JSON_THROW_ON_ERROR), self::WINDOW_SECONDS],
        );
    }
}
