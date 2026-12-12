<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// A5: the audit events of secret rotation, authority suspension and the two domain actions that A2b left
// unaudited. The detail allow-list does not change.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE audit_events DROP CONSTRAINT audit_events_event_type_check;
            ALTER TABLE audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (event_type IN (
                'installation.provisioned', 'installation.config_mismatch', 'installation.prealpha_risk_accepted',
                'installation.mode_refused',
                'hub.restore_recovery_started', 'hub.restore_recovery_step_completed', 'hub.restore_recovery_finished',
                'hub.restore_recovery_reopened',
                'key.generated', 'key.activated', 'key.rotated', 'key.revoked', 'key.retired', 'key.quarantined',
                'key.startup_check_failed',
                'authorization.issued', 'authorization.issue_refused', 'authorization.superseded', 'authorization.revoked',
                'authorization.expired', 'authorization.consumed', 'authorization.consume_refused',
                'authorization.consume_outcome_unknown',
                'attempt.cancelled', 'attempt.failed', 'attempt.expired', 'attempt.reconciliation_required', 'attempt.reconciled',
                'engine.integrity_incident', 'engine.incident_evidence_added', 'engine.incident_acknowledged',
                'engine.incident_investigating', 'engine.incident_resolved', 'engine.incident_cleared', 'engine.dispatch_unknown',
                'consent.recorded', 'consent.withdrawn',
                'audit.retention_run',
                'secret.rotated', 'secret.destroyed', 'secret.compromise_purged', 'secret.open_failed',
                'authority.suspended', 'document.version_added', 'signing_request.created', 'authorization.integrity_failed'));
            ALTER TABLE audit_events DROP CONSTRAINT audit_events_target_type_check;
            ALTER TABLE audit_events ADD CONSTRAINT audit_events_target_type_check CHECK (target_type IN (
                'installation', 'key', 'authorization', 'attempt', 'incident', 'audit',
                'tenant', 'user', 'membership', 'document_version', 'signing_request'));
            SQL);
    }

    /** Recorded events are not rewritten: discard the whole database instead. */
    public function down(): void
    {
        throw new LogicException('the audit catalogue is not reversible');
    }
};
