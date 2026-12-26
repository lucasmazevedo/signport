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
    case AuthorizationIssued = 'authorization.issued';
    case AuthorizationIssueRefused = 'authorization.issue_refused';
    case AuthorizationSuperseded = 'authorization.superseded';
    case AuthorizationRevoked = 'authorization.revoked';
    case AuthorizationExpired = 'authorization.expired';
    case AuthorizationIntegrityFailed = 'authorization.integrity_failed';
    case AuthorizationConsumed = 'authorization.consumed';
    case AuthorizationConsumeRefused = 'authorization.consume_refused';
    case AuthorizationConsumeOutcomeUnknown = 'authorization.consume_outcome_unknown';
    case SecretRotated = 'secret.rotated';
    case SecretDestroyed = 'secret.destroyed';
    case SecretCompromisePurged = 'secret.compromise_purged';
    case SecretOpenFailed = 'secret.open_failed';
    case AuthoritySuspended = 'authority.suspended';
    case DocumentVersionAdded = 'document.version_added';
    case DocumentCreated = 'document.created';
    case DocumentArchived = 'document.archived';
    case DocumentDownloaded = 'document.downloaded';
    case SigningRequestCreated = 'signing_request.created';
    case SigningRequestCancelled = 'signing_request.cancelled';
    case SigningRequestLinkIssued = 'signing_request.link_issued';
    case SigningRequestSignerClaimed = 'signing_request.signer_claimed';
    case SignatureResultReceived = 'signature.result_received';
    case SignatureResultRefused = 'signature.result_refused';
    case SignatureCompleted = 'signature.completed';
    case SignatureCompletionRefused = 'signature.completion_refused';
    case SignatureValidated = 'signature.validated';
    case SignatureHeld = 'signature.held';
    case SignaturePublished = 'signature.published';
    case SignatureFailed = 'signature.failed';
    case SignatureDownloaded = 'signature.downloaded';
    case SigningRequestExpired = 'signing_request.expired';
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
    case AccountRegistered = 'account.registered';
    case AccountEmailVerified = 'account.email_verified';
    case AccountLoginSucceeded = 'account.login_succeeded';
    case AccountLoginRefused = 'account.login_refused';
    case AccountLogout = 'account.logout';
    case AccountSessionsRevoked = 'account.sessions_revoked';
    case AccountPasswordResetRequested = 'account.password_reset_requested';
    case AccountPasswordReset = 'account.password_reset';
    case AccountPasswordChanged = 'account.password_changed';
    case AccountProfileUpdated = 'account.profile_updated';
    case AccountCreatedByOperator = 'account.created_by_operator';
    case WorkspaceProvisioned = 'workspace.provisioned';
    case WorkspaceDeveloperAccessChanged = 'workspace.developer_access_changed';
    case ApplicationCreated = 'application.created';
    case ApplicationUpdated = 'application.updated';
    case ApplicationDisabled = 'application.disabled';
    case CredentialCreated = 'credential.created';
    case CredentialRotated = 'credential.rotated';
    case CredentialRevoked = 'credential.revoked';
    case CredentialRefused = 'credential.refused';
    case OutboxEventFailed = 'outbox.event_failed';
    case SelectionIssued = 'selection.issued';
    case SelectionSuperseded = 'selection.superseded';
    case SelectionAccepted = 'selection.accepted';
    case SelectionReceiptRefused = 'selection.receipt_refused';
    case SelectionInvalidated = 'selection.invalidated';
    case SelectionUseRefused = 'selection.use_refused';

    /** An authority suspension names its own target type when it is recorded. */
    public function target(): string
    {
        return match (true) {
            $this === self::InstallationProvisioned, str_starts_with($this->value, 'hub.restore_') => 'installation',
            // A refused or failed issuance has no authorization: it names the attempt it was asked for.
            $this === self::AuthorizationIssueRefused, $this === self::AuthorizationIntegrityFailed => 'attempt',
            str_starts_with($this->value, 'authorization.') => 'authorization',
            $this === self::AuditRetentionRun => 'audit',
            $this === self::DocumentVersionAdded, $this === self::DocumentDownloaded => 'document_version',
            $this === self::DocumentCreated, $this === self::DocumentArchived => 'document',
            $this === self::WorkspaceProvisioned, $this === self::WorkspaceDeveloperAccessChanged => 'workspace',
            str_starts_with($this->value, 'application.') => 'application',
            str_starts_with($this->value, 'credential.') => 'credential',
            $this === self::OutboxEventFailed => 'outbox',
            str_starts_with($this->value, 'account.') => 'user',
            str_starts_with($this->value, 'signing_request.'), str_starts_with($this->value, 'selection.') => 'signing_request',
            str_starts_with($this->value, 'engine.incident_') => 'incident',
            str_starts_with($this->value, 'key.'), str_starts_with($this->value, 'secret.') => 'key',
            default => 'attempt',
        };
    }
}
