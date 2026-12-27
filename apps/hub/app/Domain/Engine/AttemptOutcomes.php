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
use App\Infrastructure\Database\Row;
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

    /**
     * Materializes the expiry of an attempt whose own deadline passed, or whose bound preparation expired before it was
     * consumed (plan §10, §15.4). The caller holds the attempt (L8) and its preparation (L10). An authorization still
     * issued ends in the same transaction. A consumed attempt (`signing`) is ambiguous at its deadline, since a raw
     * signature may exist: it is held for reconciliation (§10, result deadline), never silently expired.
     */
    public function expireDue(string $tenantId, string $attemptId): bool
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an attempt changes inside a transaction');
        }
        $found = $this->database->selectOne(
            'SELECT a.status, a.expires_at <= clock_timestamp() AS past, '
            ."coalesce(a.status IN ('awaiting_consent', 'awaiting_signature') AND p.expires_at <= clock_timestamp(), false) AS preparation_past, "
            ."coalesce(f.state IN ('admitted', 'completed', 'validating') AND f.finalization_deadline > clock_timestamp(), false) AS finalizing "
            .'FROM signing_attempts a LEFT JOIN engine_preparations p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.id '
            .'LEFT JOIN signing_finalizations f ON f.tenant_id = a.tenant_id AND f.attempt_id = a.id '
            ."WHERE a.tenant_id = ? AND a.id = ? AND a.status IN ('preparing', 'awaiting_consent', 'awaiting_signature', 'signing')",
            [$tenantId, $attemptId],
        );
        if ($found === null) {
            return false;
        }
        $row = Row::of($found);
        if (! $row->bool('past') && ! $row->bool('preparation_past')) {
            return false;
        }
        if ($row->string('status') === 'signing') {
            // An admitted result keeps its own deadline (D1): the Engine preparation's end does not abandon it.
            if ($row->bool('finalizing')) {
                return false;
            }

            return $this->requireReconciliation($tenantId, $attemptId, 'result_deadline');
        }
        $code = $row->bool('past') ? 'attempt_expired' : 'preparation_expired';
        $this->revocation->expire($tenantId, $attemptId);
        $this->revocation->ofAttempt($tenantId, $attemptId, AuthorizationRevocationReason::Security, ActorType::System, null);
        $this->database->update(
            "UPDATE signing_attempts SET status = 'expired', failure_code = coalesce(failure_code, ?), state_version = state_version + 1 "
            .'WHERE tenant_id = ? AND id = ?',
            [$code, $tenantId, $attemptId],
        );
        // A reservation that nobody will dispatch any more.
        $this->database->update(
            "UPDATE engine_preparations SET request_state = 'unresolved' WHERE tenant_id = ? AND attempt_id = ? AND request_state = 'reserved'",
            [$tenantId, $attemptId],
        );
        $this->audit->record(AuditEvent::AttemptExpired, ActorType::System, $attemptId, ['reason' => $code], null, $tenantId);

        return true;
    }

    /**
     * The operator's resolution of a held attempt (plan §10): `reconciliation_required` to `failed`, never back to
     * eligibility. The hold stays and the Engine preparation is marked for cleanup. The caller holds L8 and L10.
     */
    public function closeReconciliation(string $tenantId, string $attemptId): bool
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an attempt changes inside a transaction');
        }
        $changed = $this->database->update(
            "UPDATE signing_attempts SET status = 'failed', failure_code = coalesce(failure_code, 'operator_reconciliation'), "
            ."state_version = state_version + 1 WHERE tenant_id = ? AND id = ? AND status = 'reconciliation_required'",
            [$tenantId, $attemptId],
        );
        if ($changed !== 1) {
            return false;
        }
        $this->database->update(
            'UPDATE engine_preparations SET cancel_requested_at = clock_timestamp() '
            .'WHERE tenant_id = ? AND attempt_id = ? AND cancel_requested_at IS NULL',
            [$tenantId, $attemptId],
        );
        $this->audit->record(AuditEvent::AttemptFailed, ActorType::Operator, $attemptId, ['reason' => 'operator_reconciliation'], null, $tenantId);

        return true;
    }

    /**
     * Cancels an attempt that has not consumed an authorization because the key its selection was issued under is
     * revoked. An authorization still issued ends with it. The caller holds the request and the attempt (L8).
     */
    public function cancelForRevokedKey(string $tenantId, string $attemptId): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an attempt changes inside a transaction');
        }
        $scope = [$tenantId, $attemptId];
        $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE', $scope);
        $this->revocation->ofAttempt($tenantId, $attemptId, AuthorizationRevocationReason::KeyRevoked, ActorType::Operator, null);
        $changed = $this->database->update(
            "UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), failure_code = 'selection_key_revoked', "
            .'state_version = state_version + 1 WHERE tenant_id = ? AND id = ? '
            ."AND status IN ('preparing', 'awaiting_consent', 'awaiting_signature')",
            $scope,
        );
        if ($changed === 1) {
            $this->database->update(
                'UPDATE engine_preparations SET cancel_requested_at = clock_timestamp() '
                .'WHERE tenant_id = ? AND attempt_id = ? AND cancel_requested_at IS NULL',
                $scope,
            );
            $this->audit->record(AuditEvent::AttemptCancelled, ActorType::Operator, $attemptId, ['reason' => 'selection_key_revoked'], null, $tenantId);
        }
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
