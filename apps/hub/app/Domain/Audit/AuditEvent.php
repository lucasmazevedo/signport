<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Audit;

/**
 * The events this build records, from the plan's catalogue (§18.2). The database accepts the whole catalogue; a
 * later stage adds its cases here together with what emits them.
 */
enum AuditEvent: string
{
    case InstallationProvisioned = 'installation.provisioned';
    case RestoreStarted = 'hub.restore_recovery_started';
    case RestoreStep = 'hub.restore_recovery_step_completed';
    case RestoreFinished = 'hub.restore_recovery_finished';
    case RestoreReopened = 'hub.restore_recovery_reopened';
    case KeyGenerated = 'key.generated';
    case KeyActivated = 'key.activated';
    case KeyRotated = 'key.rotated';
    case KeyRevoked = 'key.revoked';
    case KeyRetired = 'key.retired';
    case KeyQuarantined = 'key.quarantined';
    case AuthorizationRevoked = 'authorization.revoked';
    case AttemptCancelled = 'attempt.cancelled';
    case AttemptFailed = 'attempt.failed';
    case AttemptExpired = 'attempt.expired';
    case AttemptReconciliationRequired = 'attempt.reconciliation_required';
    case EngineIntegrityIncident = 'engine.integrity_incident';
    case EngineIncidentEvidenceAdded = 'engine.incident_evidence_added';
    case EngineIncidentAcknowledged = 'engine.incident_acknowledged';
    case EngineIncidentInvestigating = 'engine.incident_investigating';
    case EngineIncidentResolved = 'engine.incident_resolved';
    case EngineIncidentCleared = 'engine.incident_cleared';
    case EngineDispatchUnknown = 'engine.dispatch_unknown';
    case ConsentRecorded = 'consent.recorded';
    case ConsentWithdrawn = 'consent.withdrawn';
    case AuditRetentionRun = 'audit.retention_run';

    public function target(): string
    {
        return match (true) {
            $this === self::InstallationProvisioned, str_starts_with($this->value, 'hub.restore_') => 'installation',
            $this === self::AuthorizationRevoked => 'authorization',
            $this === self::AuditRetentionRun => 'audit',
            str_starts_with($this->value, 'engine.incident_') => 'incident',
            str_starts_with($this->value, 'key.') => 'key',
            default => 'attempt',
        };
    }
}
