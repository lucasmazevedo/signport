<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\LocalAuthorization\AuthorizationRevocation;
use App\Domain\LocalAuthorization\AuthorizationRevocationReason;
use Illuminate\Database\Connection;
use LogicException;

/**
 * The attempt transitions and incidents that the Engine dispatch protocol causes (plan §10, §15.3). Every method runs
 * inside a decision transaction that already holds the attempt (L8) and its preparation (L10); each compares and sets
 * on `(status, state_version)` and returns whether it changed the attempt, so a stale view changes nothing.
 */
final readonly class AttemptOutcomes
{
    public function __construct(
        private Connection $database,
        private AuditRecorder $audit,
        private AuthorizationRevocation $revocation,
    ) {}

    public function fail(string $tenantId, string $attemptId, int $stateVersion, string $code): bool
    {
        return $this->leave($tenantId, $attemptId, $stateVersion, 'failed', $code, AuditEvent::AttemptFailed);
    }

    public function expire(string $tenantId, string $attemptId, int $stateVersion, string $code): bool
    {
        return $this->leave($tenantId, $attemptId, $stateVersion, 'expired', $code, AuditEvent::AttemptExpired);
    }

    /**
     * To `reconciliation_required` with the permanent hold (plan §10), from any non-terminal status that can still move;
     * an authorization that is still issued is revoked in the same transaction (L11).
     */
    public function requireReconciliation(string $tenantId, string $attemptId, string $code): bool
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an attempt changes inside a transaction');
        }
        $changed = $this->database->update(
            "UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, failure_code = coalesce(failure_code, ?), "
            .'state_version = state_version + 1 WHERE tenant_id = ? AND id = ? '
            ."AND (status IN ('preparing', 'awaiting_consent', 'awaiting_signature', 'signing') OR (status = 'reconciliation_required' AND NOT integrity_hold))",
            [$code, $tenantId, $attemptId],
        );
        if ($changed === 1) {
            $this->revocation->ofAttempt($tenantId, $attemptId, AuthorizationRevocationReason::IntegrityHold, ActorType::System, null);
            $this->audit->record(AuditEvent::AttemptReconciliationRequired, ActorType::System, $attemptId, ['reason' => $code], null, $tenantId);
        }

        return $changed === 1;
    }

    /** An attempt-scope incident, once per kind while uncleared (L12 under L8). Returns whether it was newly opened. */
    public function openIncident(string $tenantId, string $attemptId, string $kind): bool
    {
        $key = hash('sha256', "attempt|$attemptId|$kind");
        $opened = $this->database->affectingStatement(
            'INSERT INTO engine_integrity_incidents (incident_key, scope, tenant_id, attempt_id, kind, status, opened_integrity_generation, detected_at) '
            ."SELECT ?, 'attempt', ?, ?, ?, 'open', integrity_generation, clock_timestamp() FROM installation "
            ."ON CONFLICT (incident_key) WHERE status <> 'cleared' DO NOTHING",
            [$key, $tenantId, $attemptId, $kind],
        ) === 1;
        if ($opened) {
            $this->audit->record(AuditEvent::EngineIntegrityIncident, ActorType::System, $attemptId, ['kind' => $kind, 'incident_key' => $key], null, $tenantId);
        }

        return $opened;
    }

    public function hasUnclearedIncident(string $tenantId, string $attemptId): bool
    {
        return $this->database->selectOne(
            "SELECT 1 FROM engine_integrity_incidents WHERE status <> 'cleared' AND (scope = 'global' OR (tenant_id = ? AND attempt_id = ?)) LIMIT 1",
            [$tenantId, $attemptId],
        ) !== null;
    }

    private function leave(string $tenantId, string $attemptId, int $stateVersion, string $status, string $code, AuditEvent $event): bool
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an attempt changes inside a transaction');
        }
        $changed = $this->database->update(
            'UPDATE signing_attempts SET status = ?, failure_code = ?, state_version = state_version + 1 '
            ."WHERE tenant_id = ? AND id = ? AND status = 'preparing' AND state_version = ?",
            [$status, $code, $tenantId, $attemptId, $stateVersion],
        );
        if ($changed === 1) {
            $this->audit->record($event, ActorType::System, $attemptId, ['reason' => $code], null, $tenantId);
        }

        return $changed === 1;
    }
}
