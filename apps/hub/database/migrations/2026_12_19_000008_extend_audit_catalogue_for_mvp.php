<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-1 (ADR-0020): the audit catalogue is one CHECK list, so every event, target type and actor type that MVP-1 to
// MVP-5 will write is added here, once. A later milestone adds PHP cases for what it emits and never edits this list,
// which keeps parallel branches from overwriting each other's events. The detail allow-list does not change.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
            ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check CHECK (actor_type IN (
                'operator', 'system', 'user', 'capability', 'application'));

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
                'authority.suspended', 'document.version_added', 'signing_request.created', 'authorization.integrity_failed',
                -- MVP-1: accounts and the personal workspace.
                'account.registered', 'account.email_verified', 'account.login_succeeded', 'account.login_refused',
                'account.logout', 'account.sessions_revoked', 'account.password_reset_requested', 'account.password_reset',
                'account.password_changed', 'account.profile_updated', 'account.created_by_operator',
                'workspace.provisioned', 'workspace.developer_access_changed',
                -- MVP-2: documents.
                'document.created', 'document.archived', 'document.downloaded',
                -- MVP-3: applications and the public API.
                'application.created', 'application.updated', 'application.disabled', 'credential.created',
                'credential.rotated', 'credential.revoked', 'credential.refused', 'signing_request.cancelled',
                'signing_request.signer_claimed', 'signing_request.link_issued',
                -- MVP-4 and MVP-5: signing results, publication and webhooks.
                'signature.result_received', 'signature.result_refused', 'signature.published', 'signature.failed',
                'webhook.endpoint_created', 'webhook.endpoint_disabled', 'webhook.delivered', 'webhook.delivery_failed',
                'outbox.event_failed'));

            ALTER TABLE audit_events DROP CONSTRAINT audit_events_target_type_check;
            ALTER TABLE audit_events ADD CONSTRAINT audit_events_target_type_check CHECK (target_type IN (
                'installation', 'key', 'authorization', 'attempt', 'incident', 'audit',
                'tenant', 'user', 'membership', 'document_version', 'signing_request',
                'workspace', 'document', 'application', 'credential', 'signature', 'webhook', 'outbox'));
            SQL);
    }

    /** Recorded events are not rewritten: discard the whole database instead. */
    public function down(): void
    {
        throw new LogicException('the audit catalogue is not reversible');
    }
};
