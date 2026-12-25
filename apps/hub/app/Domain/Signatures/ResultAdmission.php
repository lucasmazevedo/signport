<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceState;
use App\Domain\PublicApi\InstallationSecrets;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use SensitiveParameter;

/**
 * Admission of a raw signature: the second half of HUB-13. The bytes are untrusted input. They are admitted only for
 * the bound signer's attempt that consumed its authorization and is still eligible in every respect, decided under
 * locks and with one instant. Admission is a receipt, not a signature of the document: verifying the bytes, completing,
 * validating and publishing belong to the Engine and MVP-5. No route calls this yet: the browser contract is decided
 * with the desktop path (MVP-4b).
 */
final readonly class ResultAdmission
{
    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private InstallationIdentity $identity,
        private OperatingMode $operatingMode,
        private AttemptOutcomes $outcomes,
        private AuditRecorder $audit,
        private InstallationSecrets $secrets,
    ) {}

    /**
     * Idempotent for the same bytes while the attempt stays eligible; other bytes never replace them.
     *
     * @return bool false when the same result had already been received
     *
     * @throws DomainRefused
     */
    public function admit(Actor $actor, string $attemptId, #[SensitiveParameter] string $signature): bool
    {
        $refusal = $this->operatingMode->modeRefusalReason();
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }
        if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $attemptId) !== 1) {
            throw DomainRefused::notFound();
        }
        $known = false;
        try {
            return Locks::decision($this->database, function () use ($actor, $attemptId, $signature, &$known): bool {
                $installation = $this->identity->current();
                if ($installation->serviceState !== ServiceState::Serving) {
                    throw DomainRefused::unavailable('the installation is recovering');
                }
                $membership = $this->tenancy->requireActiveMembership($actor);
                $scope = [$actor->tenantId, $attemptId];
                $requestId = Row::of($this->database->selectOne(
                    'SELECT r.id FROM signing_requests r JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id '
                    .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ? FOR SHARE OF r',
                    [...$scope, $membership->id],
                ) ?? throw DomainRefused::notFound())->string('id');
                $known = true;
                $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', $scope);
                $this->database->select('SELECT 1 FROM consents WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', $scope);
                $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', $scope);
                $this->database->select('SELECT 1 FROM local_authorizations WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', $scope);
                $this->database->select(
                    'SELECT 1 FROM documents d JOIN document_versions v ON v.tenant_id = d.tenant_id AND v.document_id = d.id '
                    .'JOIN signing_attempts a ON a.tenant_id = v.tenant_id AND a.document_version_id = v.id WHERE a.tenant_id = ? AND a.id = ? FOR SHARE OF d', $scope,
                );
                if (strlen($signature) < 256 || strlen($signature) > 512) {
                    throw DomainRefused::conflict('not a signature of the expected size');
                }
                $state = Row::of($this->database->selectOne(
                    'WITH d AS (SELECT clock_timestamp() AS t) SELECT a.status, a.integrity_hold, a.restore_epoch, a.integrity_generation, '
                    .'d.t < a.expires_at AS unexpired, coalesce(d.t < p.expires_at, false) AS preparation_running, p.request_state, '
                    .'a.certificate_sha256 = p.certificate_sha256 AS same_certificate, r.status AS request_status, '
                    .'a.document_version_id = r.document_version_id AS same_version, doc.archived_at IS NULL AS unarchived, '
                    .'c.withdrawn_at IS NULL AND c.attempt_id IS NOT NULL AND c.restore_epoch = a.restore_epoch AS consented, '
                    .'l.id AS authorization_id, l.restore_epoch AS authorization_epoch, l.manifest_sha256 = c.manifest_sha256 AS same_manifest, '
                    .'NOT EXISTS (SELECT 1 FROM application_signing_requests i WHERE i.tenant_id = r.tenant_id AND i.request_id = r.id AND i.expires_at <= d.t) AS within_deadline, '
                    .'NOT EXISTS (SELECT 1 FROM application_signing_requests i JOIN applications app ON app.id = i.application_id '
                    ."WHERE i.tenant_id = r.tenant_id AND i.request_id = r.id AND app.status <> 'active') AS application_active "
                    .'FROM d CROSS JOIN signing_attempts a '
                    .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
                    .'JOIN document_versions v ON v.tenant_id = a.tenant_id AND v.id = a.document_version_id '
                    .'JOIN documents doc ON doc.tenant_id = v.tenant_id AND doc.id = v.document_id '
                    .'LEFT JOIN consents c ON c.tenant_id = a.tenant_id AND c.attempt_id = a.id '
                    .'LEFT JOIN engine_preparations p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.id '
                    ."LEFT JOIN local_authorizations l ON l.tenant_id = a.tenant_id AND l.attempt_id = a.id AND l.status = 'consumed' "
                    .'WHERE a.tenant_id = ? AND a.id = ?',
                    $scope,
                ));
                $reason = match (true) {
                    $state->string('status') !== 'signing' => 'attempt_not_signing',
                    $state->bool('integrity_hold') => 'integrity_hold',
                    $state->int('restore_epoch') !== $installation->restoreEpoch => 'restore_epoch',
                    $state->int('integrity_generation') !== $installation->integrityGeneration,
                    $this->outcomes->hasUnclearedIncident($actor->tenantId, $attemptId),
                    $this->database->selectOne("SELECT 1 FROM engine_integrity_incidents WHERE scope = 'global' AND status <> 'cleared' LIMIT 1") !== null => 'integrity_incident',
                    ! $state->bool('unexpired') => 'attempt_expired',
                    $state->nullableString('authorization_id') === null => 'authorization_not_consumed',
                    $state->int('authorization_epoch') !== $installation->restoreEpoch => 'restore_epoch',
                    $state->nullableString('request_state') !== 'bound' || ! $state->bool('preparation_running') => 'preparation_not_usable',
                    ! $state->bool('same_certificate') => 'certificate_mismatch',
                    $state->string('request_status') !== 'open' => 'request_not_open',
                    ! $state->bool('same_version') || ! $state->bool('unarchived') => 'document_not_eligible',
                    ! $state->bool('consented') || ! $state->bool('same_manifest') => 'consent_not_valid',
                    ! $state->bool('within_deadline') => 'request_expired',
                    ! $state->bool('application_active') => 'application_not_active',
                    default => null,
                };
                if ($reason !== null) {
                    throw new InadmissibleResult($reason, $requestId);
                }
                $hash = hash('sha256', $signature);
                $received = $this->database->selectOne('SELECT signature_sha256 FROM signing_results WHERE tenant_id = ? AND attempt_id = ?', $scope);
                if ($received !== null) {
                    return Row::of($received)->string('signature_sha256') === $hash ? false : throw new InadmissibleResult('another_result', $requestId);
                }
                // Sealed at rest, never logged; wiped once the artifact is recorded. The finalization it starts has its own
                // deadline (D1), bounded by what the Engine keeps of an operation.
                $this->database->insert(
                    'INSERT INTO signing_results (attempt_id, tenant_id, authorization_id, restore_epoch, signature_enc, signature_sha256) VALUES (?, ?, ?, ?, ?, ?)',
                    [$attemptId, $actor->tenantId, $state->string('authorization_id'), $installation->restoreEpoch, $this->secrets->seal($signature), $hash],
                );
                $this->database->insert(
                    'INSERT INTO signing_finalizations (attempt_id, tenant_id, signing_request_id, document_version_id, restore_epoch, finalization_deadline, complete_key) '
                    ."SELECT a.id, a.tenant_id, a.signing_request_id, a.document_version_id, a.restore_epoch, clock_timestamp() + make_interval(secs => ?), 'fin-' || replace(a.id::text, '-', '') "
                    .'FROM signing_attempts a WHERE a.tenant_id = ? AND a.id = ?',
                    [min(config()->integer('signport.finalization_window_seconds'), intdiv(config()->integer('signport.engine.idempotency_retention_assumed_seconds'), 2)), $actor->tenantId, $attemptId],
                );
                $this->audit->record(AuditEvent::SignatureResultReceived, ActorType::User, $attemptId, [], $actor->userId, $actor->tenantId);

                return true;
            });
        } catch (InadmissibleResult $refused) {
            $this->auditRefusal($actor, $attemptId, $refused->reason);
            throw DomainRefused::conflict('the result cannot be admitted');
        } catch (DomainRefused $refused) {
            if ($known) {
                $this->auditRefusal($actor, $attemptId, 'malformed_or_ineligible');
            }
            throw $refused;
        }
    }

    private function auditRefusal(Actor $actor, string $attemptId, string $reason): void
    {
        $this->database->transaction(fn () => $this->audit->record(AuditEvent::SignatureResultRefused, ActorType::User, $attemptId,
            ['reason' => $reason], $actor->userId, $actor->tenantId, 'refused'));
    }
}
