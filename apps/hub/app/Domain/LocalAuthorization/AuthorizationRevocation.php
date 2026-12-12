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
 * Removes the usability of issued authorizations, and with it their sealed response. Every method that writes runs
 * inside the caller's transaction, under the caller's locks, takes the rows at L11 and audits each one with the
 * change. Creating an authorization belongs to IssueAuthorization.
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

    /** One authorization whose sealed response or claims cannot be trusted (plan §15.1). */
    public function ofAuthorization(string $tenantId, string $authorizationId, AuthorizationRevocationReason $reason): void
    {
        $this->revoke('tenant_id = ? AND id = ?', [$tenantId, $authorizationId], $reason, ActorType::System, null);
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

    /** Atomic supersession (plan §9, I-5): inside the transaction that inserts the replacement. */
    public function supersede(string $tenantId, string $attemptId, string $actorId): void
    {
        $this->expire($tenantId, $attemptId);
        $this->revoke('tenant_id = ? AND attempt_id = ?', [$tenantId, $attemptId], AuthorizationRevocationReason::Superseded,
            ActorType::User, $actorId, AuditEvent::AuthorizationSuperseded);
    }

    /**
     * Materializes `expired` for the issued authorizations of one attempt whose time has passed (plan §9.2). Terminal
     * whatever the clock later reads.
     */
    public function expire(string $tenantId, string $attemptId): int
    {
        $this->requireTransaction();
        $rows = $this->database->select(
            'SELECT id FROM local_authorizations WHERE tenant_id = ? AND attempt_id = ? AND status = \'issued\' '
            .'AND expires_at <= clock_timestamp() ORDER BY id FOR NO KEY UPDATE',
            [$tenantId, $attemptId],
        );
        foreach ($rows as $found) {
            $id = Row::of($found)->string('id');
            $this->database->update(
                "UPDATE local_authorizations SET status = 'expired', expired_at = clock_timestamp(), "
                .'sealed_response = NULL, sealed_response_key_id = NULL WHERE id = ?',
                [$id],
            );
            $this->audit->record(AuditEvent::AuthorizationExpired, ActorType::System, $id, ['attempt_id' => $attemptId], null, $tenantId);
        }

        return count($rows);
    }

    /** The compromise procedure: no stored response survives. @return int how many were removed */
    public function purgeSealedResponses(): int
    {
        $this->requireTransaction();

        return $this->database->update(
            'UPDATE local_authorizations SET sealed_response = NULL, sealed_response_key_id = NULL WHERE sealed_response IS NOT NULL',
        );
    }

    public function keyHasIssued(string $kid): bool
    {
        return $this->database->selectOne("SELECT 1 FROM local_authorizations WHERE kid = ? AND status = 'issued' LIMIT 1", [$kid]) !== null;
    }

    /** @param list<string> $values */
    private function revoke(
        string $predicate,
        array $values,
        AuthorizationRevocationReason $reason,
        ActorType $actor,
        ?string $actorId,
        AuditEvent $event = AuditEvent::AuthorizationRevoked,
    ): void {
        $this->requireTransaction();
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
            $this->audit->record($event, $actor, $row->string('id'),
                ['reason' => $reason->value, 'attempt_id' => $row->string('attempt_id')], $actorId, $row->string('tenant_id'));
        }
    }

    private function requireTransaction(): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('authorizations change inside a transaction');
        }
    }
}
