<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\Capability;
use App\Domain\Installation\OperatingMode;
use App\Domain\LocalAuthorization\AuthorizationRevocation;
use App\Domain\LocalAuthorization\AuthorizationRevocationReason;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;

/**
 * Signing requests and the cancellation of attempts. Attempts are created by StartAttempt (A4b). Cancelling reduces
 * trust and works in any operating mode; creating a request needs a usable one.
 */
final readonly class SigningWorkflow
{
    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private AuthorizationRevocation $revocation,
        private AuditRecorder $audit,
        private OperatingMode $operatingMode,
    ) {}

    /** @return string the request id */
    public function createRequest(Actor $actor, string $versionId, string $signerMembershipId, Purpose $purpose, bool $selfRequested = false, ?Closure $commit = null): string
    {
        $refusal = $this->operatingMode->capabilityRefusalReason(Capability::Requests);
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }

        return Locks::decision($this->database, function () use ($actor, $versionId, $signerMembershipId, $purpose, $selfRequested, $commit): string {
            $this->tenancy->requireAdministrator($actor);
            $signer = $this->database->selectOne(
                'SELECT 1 FROM tenant_memberships m JOIN users u ON u.id = m.user_id '
                ."WHERE m.tenant_id = ? AND m.id = ? AND m.status = 'active' AND u.status = 'active' FOR SHARE OF m, u",
                [$actor->tenantId, $signerMembershipId],
            );
            // The document is held FOR SHARE while the request is written, so that archiving (which takes it FOR NO KEY
            // UPDATE and looks for open requests) cannot slip between this check and the insert.
            $version = $this->database->selectOne(
                'SELECT d.archived_at FROM document_versions v JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
                .'WHERE v.tenant_id = ? AND v.id = ? AND v.immutable_at IS NOT NULL FOR SHARE OF d',
                [$actor->tenantId, $versionId],
            );
            if ($signer === null || $version === null) {
                throw DomainRefused::notFound();
            }
            if (Row::of($version)->nullableString('archived_at') !== null) {
                throw DomainRefused::conflict('the document is archived');
            }
            $id = (string) Str::uuid7();
            // One open request of the person's own per version (migration 000030): a refusal they can act on. Only that
            // index is answered this way; any other violation stays the error it is.
            $inserted = $this->database->affectingStatement(
                'INSERT INTO signing_requests (id, tenant_id, document_version_id, signer_membership_id, purpose_code, policy, status, self_requested) '
                ."VALUES (?, ?, ?, ?, ?, 'icpbr-pades-rb', 'open', ?) "
                ."ON CONFLICT (tenant_id, document_version_id, signer_membership_id) WHERE status = 'open' AND self_requested DO NOTHING",
                [$id, $actor->tenantId, $versionId, $signerMembershipId, $purpose->value, $selfRequested ? 'true' : 'false'],
            );
            if ($inserted !== 1) {
                throw DomainRefused::conflict('this version already has an open request of your own');
            }
            $this->audit->record(AuditEvent::SigningRequestCreated, ActorType::User, $id, [], $actor->userId, $actor->tenantId);
            if ($commit !== null) {
                $commit($id);
            }

            return $id;
        });
    }

    /** By the bound signer. Cancels every attempt that is not already terminal. */
    public function cancelRequest(Actor $actor, string $requestId): void
    {
        Locks::decision($this->database, function () use ($actor, $requestId): void {
            $membership = $this->tenancy->requireActiveMembership($actor);
            $request = Row::of($this->database->selectOne(
                'SELECT status FROM signing_requests WHERE tenant_id = ? AND id = ? AND signer_membership_id = ? FOR NO KEY UPDATE',
                [$actor->tenantId, $requestId, $membership->id],
            ) ?? throw DomainRefused::notFound());
            if ($request->string('status') !== 'open') {
                throw DomainRefused::conflict('the signing request is not open');
            }
            $this->requireCancellable($actor->tenantId, $requestId);
            $attempts = $this->database->select(
                'SELECT id FROM signing_attempts WHERE tenant_id = ? AND signing_request_id = ? '
                ."AND status NOT IN ('failed', 'cancelled', 'expired', 'signed') ORDER BY id FOR NO KEY UPDATE",
                [$actor->tenantId, $requestId],
            );
            foreach ($attempts as $attempt) {
                $this->cancelLocked($actor, Row::of($attempt)->string('id'), null);
            }
            // The database dates an invitation's cancellation, ends its link and releases its use, once.
            $this->database->update("UPDATE signing_requests SET status = 'cancelled' WHERE tenant_id = ? AND id = ?", [$actor->tenantId, $requestId]);
            $this->audit->record(AuditEvent::SigningRequestCancelled, ActorType::User, $requestId, [], $actor->userId, $actor->tenantId);
        });
    }

    /**
     * Two states the signer may not cancel: an invitation whose deadline passed with nothing under way (it has ended),
     * and a request whose use is reserved while the outcome of a consumed authorization is unknown, since cancelling
     * would release that use before anyone knows what happened.
     */
    private function requireCancellable(string $tenantId, string $requestId): void
    {
        $state = Row::of($this->database->selectOne(
            "SELECT EXISTS (SELECT 1 FROM application_signing_requests i WHERE i.tenant_id = r.tenant_id AND i.request_id = r.id
                    AND i.expires_at <= clock_timestamp()) AS expired,
                EXISTS (SELECT 1 FROM signing_attempts a WHERE a.tenant_id = r.tenant_id AND a.signing_request_id = r.id
                    AND a.status NOT IN ('failed', 'cancelled', 'expired', 'signed')) AS active,
                EXISTS (SELECT 1 FROM signing_usage u JOIN signing_attempts a ON a.tenant_id = u.tenant_id AND a.signing_request_id = u.request_id
                    JOIN local_authorizations l ON l.tenant_id = a.tenant_id AND l.attempt_id = a.id AND l.status = 'consumed'
                    WHERE u.tenant_id = r.tenant_id AND u.request_id = r.id AND u.state = 'reserved'
                    AND a.status IN ('signing', 'reconciliation_required')) AS ambiguous
             FROM signing_requests r WHERE r.tenant_id = ? AND r.id = ?",
            [$tenantId, $requestId],
        ));
        if ($state->bool('expired') && ! $state->bool('active')) {
            throw DomainRefused::conflict('the request has already ended');
        }
        if ($state->bool('ambiguous')) {
            throw DomainRefused::conflict('the outcome of a signature is still being verified');
        }
    }

    /** By the bound signer. A consumed attempt may be cancelled too; refusing its signature is a P5 obligation. */
    public function cancelAttempt(Actor $actor, string $attemptId): void
    {
        Locks::decision($this->database, function () use ($actor, $attemptId): void {
            $membership = $this->tenancy->requireActiveMembership($actor);
            $request = $this->database->selectOne(
                'SELECT r.id FROM signing_requests r JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id '
                .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ? FOR SHARE OF r',
                [$actor->tenantId, $attemptId, $membership->id],
            ) ?? throw DomainRefused::notFound();
            $attempt = Row::of($this->database->selectOne(
                'SELECT status FROM signing_attempts WHERE tenant_id = ? AND id = ? AND signing_request_id = ? FOR NO KEY UPDATE',
                [$actor->tenantId, $attemptId, Row::of($request)->string('id')],
            ));
            if (in_array($attempt->string('status'), ['failed', 'cancelled', 'expired', 'signed'], true)) {
                throw DomainRefused::conflict('the attempt is already terminal');
            }
            $this->cancelLocked($actor, $attemptId, null);
        });
    }

    /** Inside a decision transaction that holds the attempt row (L8): L10, then L11, then the audit event. */
    public function cancelLocked(Actor $actor, string $attemptId, ?string $failureCode): void
    {
        $scope = [$actor->tenantId, $attemptId];
        $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE', $scope);
        $this->revocation->ofAttempt($actor->tenantId, $attemptId, AuthorizationRevocationReason::AttemptCancelled, ActorType::User, $actor->userId);
        $cancelled = $this->database->update(
            "UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), failure_code = ?, "
            .'state_version = state_version + 1 WHERE tenant_id = ? AND id = ?',
            [$failureCode, ...$scope],
        );
        if ($cancelled !== 1) {
            throw DomainRefused::notFound();
        }
        // The Engine DELETE is sent through the dispatch protocol (A4b); this records that it is wanted.
        $this->database->update(
            'UPDATE engine_preparations SET cancel_requested_at = clock_timestamp() '
            .'WHERE tenant_id = ? AND attempt_id = ? AND cancel_requested_at IS NULL',
            $scope,
        );
        $this->audit->record(AuditEvent::AttemptCancelled, ActorType::User, $attemptId,
            $failureCode === null ? [] : ['reason' => $failureCode], $actor->userId, $actor->tenantId);
    }
}
