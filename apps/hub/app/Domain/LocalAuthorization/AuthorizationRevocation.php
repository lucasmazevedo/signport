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
use RuntimeException;

/**
 * Removes the usability of issued authorizations, and with it their sealed response. Every method that writes runs
 * inside the caller's transaction, under the caller's locks, takes the rows at L11 and audits each one with the
 * change. Creating an authorization belongs to IssueAuthorization.
 *
 * Every timestamp is a decision instant sampled once after the row locks (plan §9.3): the caller's t_d when the
 * change is part of a decision that already has one, otherwise one of its own. The statement refuses a database clock
 * that stepped back since then.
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
    public function ofAuthorization(string $tenantId, string $authorizationId, AuthorizationRevocationReason $reason, string $decidedAt): void
    {
        $this->revoke('tenant_id = ? AND id = ?', [$tenantId, $authorizationId], $reason, ActorType::System, null, decidedAt: $decidedAt);
    }

    /** By the bound signer. The stored reason is fixed; the client's word is only the audit label. */
    public function bySigner(string $tenantId, string $authorizationId, string $actorId, string $label, string $decidedAt): void
    {
        $this->revoke('tenant_id = ? AND id = ?', [$tenantId, $authorizationId], AuthorizationRevocationReason::UserCancelled,
            ActorType::User, $actorId, decidedAt: $decidedAt, label: $label);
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
    public function supersede(string $tenantId, string $attemptId, string $actorId, string $decidedAt): void
    {
        $this->expire($tenantId, $attemptId, $decidedAt);
        $this->revoke('tenant_id = ? AND attempt_id = ?', [$tenantId, $attemptId], AuthorizationRevocationReason::Superseded,
            ActorType::User, $actorId, AuditEvent::AuthorizationSuperseded, $decidedAt);
    }

    /**
     * Materializes `expired` for the issued authorizations of one attempt whose time has passed (plan §9.2). Terminal
     * whatever the clock later reads.
     */
    public function expire(string $tenantId, string $attemptId, ?string $decidedAt = null): int
    {
        $this->requireTransaction();
        $rows = $this->database->select(
            'SELECT id FROM local_authorizations WHERE tenant_id = ? AND attempt_id = ? AND status = \'issued\' ORDER BY id FOR NO KEY UPDATE',
            [$tenantId, $attemptId],
        );
        if ($rows === []) {
            return 0;
        }
        $decidedAt ??= $this->sample();
        $expired = 0;
        foreach ($rows as $found) {
            $id = Row::of($found)->string('id');
            $changed = $this->database->update(
                "UPDATE local_authorizations SET status = 'expired', expired_at = ?::timestamptz, "
                .'sealed_response = NULL, sealed_response_key_id = NULL '
                .'WHERE id = ? AND expires_at <= ?::timestamptz AND clock_timestamp() >= ?::timestamptz',
                [$decidedAt, $id, $decidedAt, $decidedAt],
            );
            if ($changed === 1) {
                $this->audit->record(AuditEvent::AuthorizationExpired, ActorType::System, $id, ['attempt_id' => $attemptId], null, $tenantId);
                $expired++;
            }
        }

        return $expired;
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
        ?string $decidedAt = null,
        ?string $label = null,
    ): void {
        $this->requireTransaction();
        $rows = $this->database->select(
            "SELECT id, tenant_id, attempt_id FROM local_authorizations WHERE $predicate AND status = 'issued' ORDER BY id LIMIT "
            .self::BATCH.' FOR NO KEY UPDATE',
            $values,
        );
        if ($rows === []) {
            return;
        }
        $decidedAt ??= $this->sample();
        foreach ($rows as $found) {
            $row = Row::of($found);
            $changed = $this->database->update(
                "UPDATE local_authorizations SET status = 'revoked', revoked_at = ?::timestamptz, revocation_reason = ?, "
                .'sealed_response = NULL, sealed_response_key_id = NULL WHERE id = ? AND clock_timestamp() >= ?::timestamptz',
                [$decidedAt, $reason->value, $row->string('id'), $decidedAt],
            );
            // A revocation is never skipped: the whole transaction fails instead.
            if ($changed !== 1) {
                throw new RuntimeException('the database clock stepped back during a revocation');
            }
            $this->audit->record($event, $actor, $row->string('id'),
                ['reason' => $label ?? $reason->value, 'attempt_id' => $row->string('attempt_id')], $actorId, $row->string('tenant_id'));
        }
    }

    private function sample(): string
    {
        return Row::of($this->database->selectOne('SELECT clock_timestamp()::text AS instant'))->string('instant');
    }

    private function requireTransaction(): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('authorizations change inside a transaction');
        }
    }
}
