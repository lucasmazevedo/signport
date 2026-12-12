<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Domain\DomainRefused;
use App\Domain\LocalAuthorization\Secrets\SecretStore;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use SensitiveParameter;

/**
 * The identity of a client's `Idempotency-Key` for issuance and revocation (plan §15.1, §15.2): the HMAC of the key
 * under every secret a live record may name. The caller holds F0 shared, so no rotation runs between the lookup and
 * the insert.
 */
final readonly class IdempotencyRecords
{
    public function __construct(private Connection $database, private SecretStore $secrets) {}

    /**
     * The record of this client key. Refuses a different request under the same key. `$lock` takes L2.
     *
     * @throws DomainRefused
     */
    public function find(
        string $scope,
        string $tenantId,
        string $membershipId,
        #[SensitiveParameter] string $clientKey,
        string $fingerprint,
        bool $lock = false,
    ): ?Row {
        $hashes = $this->secrets->hashes($clientKey);
        $values = [$scope, $tenantId, $membershipId];
        foreach ($hashes as $secretId => $hash) {
            array_push($values, $secretId, $hash);
        }
        $found = $this->database->selectOne(
            'SELECT id, request_fingerprint, authorization_id FROM idempotency_records WHERE scope = ? AND tenant_id = ? AND membership_id = ? AND expires_at > clock_timestamp() AND ('
            .implode(' OR ', array_fill(0, count($hashes), '(hmac_key_id = ? AND key_hash = ?)')).') ORDER BY id LIMIT 1'
            .($lock ? ' FOR NO KEY UPDATE' : ''),
            $values,
        );
        if ($found === null) {
            return null;
        }
        $row = Row::of($found);

        return hash_equals($row->string('request_fingerprint'), $fingerprint) ? $row : throw DomainRefused::idempotencyConflict();
    }

    /**
     * L2. Returns the earlier record of this key, or inserts one for this request.
     *
     * @return array{?Row, ?string} the earlier record, or the id of the new one
     *
     * @throws DomainRefused
     */
    public function claim(
        string $scope,
        string $tenantId,
        string $membershipId,
        #[SensitiveParameter] string $clientKey,
        string $fingerprint,
    ): array {
        $record = $this->find($scope, $tenantId, $membershipId, $clientKey, $fingerprint, lock: true);
        if ($record !== null) {
            return [$record, null];
        }
        $hashes = $this->secrets->hashes($clientKey);
        // A record past its 24 hours no longer is this key's identity; it would block the unique key.
        foreach ($hashes as $secretId => $hash) {
            $this->database->delete(
                'DELETE FROM idempotency_records WHERE scope = ? AND tenant_id = ? AND membership_id = ? '
                .'AND hmac_key_id = ? AND key_hash = ? AND expires_at <= clock_timestamp()',
                [$scope, $tenantId, $membershipId, $secretId, $hash],
            );
        }
        $id = (string) Str::uuid7();
        $inserted = $this->database->affectingStatement(
            'INSERT INTO idempotency_records (id, scope, tenant_id, membership_id, hmac_key_id, key_hash, request_fingerprint, expires_at) '
            ."VALUES (?, ?, ?, ?, ?, ?, ?, clock_timestamp() + interval '24 hours') "
            .'ON CONFLICT (scope, membership_id, hmac_key_id, key_hash) DO NOTHING',
            [$id, $scope, $tenantId, $membershipId, array_key_first($hashes), reset($hashes), $fingerprint],
        );
        if ($inserted === 1) {
            return [null, $id];
        }

        // A concurrent request with the same key committed first: its record is now visible.
        return [$this->find($scope, $tenantId, $membershipId, $clientKey, $fingerprint, lock: true)
            ?? throw DomainRefused::unavailable('the idempotency record is not visible'), null];
    }

    public function complete(string $tenantId, string $recordId, string $authorizationId, int $status): void
    {
        $this->database->update('UPDATE idempotency_records SET authorization_id = ?, response_status = ? WHERE tenant_id = ? AND id = ?',
            [$authorizationId, $status, $tenantId, $recordId]);
    }
}
