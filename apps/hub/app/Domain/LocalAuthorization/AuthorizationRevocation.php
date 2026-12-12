<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use LogicException;

/**
 * Removes the usability of issued authorizations, and nothing else: issuance and consumption belong to later
 * stages. Every method that writes runs inside the caller's transaction, under the caller's locks, takes the rows
 * at L11 and audits each one with the change.
 */
final readonly class AuthorizationRevocation
{
    /** Rows per transaction when a key is revoked (plan §14.3 step 5). */
    private const int BATCH = 100;

    public function __construct(private Connection $database, private AuditRecorder $audit) {}

    public function ofAttempt(string $tenantId, string $attemptId, AuthorizationRevocationReason $reason, ActorType $actor, ?string $actorId): void
    {
        $this->revoke('tenant_id = ? AND attempt_id = ?', [$tenantId, $attemptId], $reason, $actor, $actorId);
    }

    /** One batch of the authorizations still issued under a key. */
    public function batchOfKey(string $kid): void
    {
        $this->revoke('kid = ?', [$kid], AuthorizationRevocationReason::KeyRevoked, ActorType::Operator, null);
    }

    /** Executed only after the admission fence is closed and recovery holds L0 and L1. */
    public function afterRestore(): void
    {
        while ($this->database->selectOne("SELECT 1 FROM local_authorizations WHERE status = 'issued' LIMIT 1") !== null) {
            $this->revoke('true', [], AuthorizationRevocationReason::RestoreRecovery, ActorType::Operator, null);
        }
    }

    public function keyHasIssued(string $kid): bool
    {
        return $this->database->selectOne("SELECT 1 FROM local_authorizations WHERE kid = ? AND status = 'issued' LIMIT 1", [$kid]) !== null;
    }

    /** @param list<string> $values */
    private function revoke(string $predicate, array $values, AuthorizationRevocationReason $reason, ActorType $actor, ?string $actorId): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('authorizations are revoked inside a transaction');
        }
        $rows = $this->database->select(
            "SELECT id, tenant_id, attempt_id FROM local_authorizations WHERE $predicate AND status = 'issued' ORDER BY id LIMIT "
            .self::BATCH.' FOR NO KEY UPDATE',
            $values,
        );
        foreach ($rows as $found) {
            $row = Row::of($found);
            $this->database->update(
                "UPDATE local_authorizations SET status = 'revoked', revoked_at = clock_timestamp(), revocation_reason = ?, "
                .'sealed_response = NULL, sealed_response_key_id = NULL WHERE id = ?',
                [$reason->value, $row->string('id')],
            );
            $this->audit->record(AuditEvent::AuthorizationRevoked, $actor, $row->string('id'),
                ['reason' => $reason->value, 'attempt_id' => $row->string('attempt_id')], $actorId, $row->string('tenant_id'));
        }
    }
}
