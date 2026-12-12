<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Consent;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Installation\Installation;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceState;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use SensitiveParameter;

/**
 * Web consent over one attempt (plan §10, §18.1). The manifest is encrypted at rest and only its hash is audited.
 * Withdrawal is final: it cancels the attempt and revokes any issued authorization in the same transaction.
 */
final readonly class Consents
{
    private const string CONTEXT = 'SELECT a.status, a.integrity_hold, a.restore_epoch, a.integrity_generation, '
        .'a.certificate_label, a.certificate_sha256, r.status AS request_status, r.purpose_code, u.display_name, d.display_label, '
        .'v.version_number, v.sha256, '
        .'coalesce(p.certificate_sha256 = a.certificate_sha256 AND p.expires_at > clock_timestamp(), false) '
        ."AND coalesce(p.request_state = 'bound', false) AS preparation_usable, "
        .'a.expires_at > clock_timestamp() AS unexpired '
        .'FROM signing_attempts a '
        .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
        .'JOIN tenant_memberships m ON m.tenant_id = r.tenant_id AND m.id = r.signer_membership_id '
        .'JOIN users u ON u.id = m.user_id '
        .'JOIN document_versions v ON v.tenant_id = a.tenant_id AND v.id = a.document_version_id '
        .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
        .'LEFT JOIN engine_preparations p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.id '
        .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ?';

    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private InstallationIdentity $identity,
        private ConsentManifestFactory $manifests,
        private SigningWorkflow $workflow,
        private AuditRecorder $audit,
        private OperatingMode $operatingMode,
        private StringEncrypter $encrypter,
        private AttemptOutcomes $engineOutcomes,
    ) {}

    /** The attempt's status, for its bound signer only: which page to show. */
    public function status(Actor $actor, string $attemptId): string
    {
        return Locks::decision($this->database, function () use ($actor, $attemptId): string {
            $membership = $this->tenancy->requireActiveMembership($actor);

            return Row::of($this->database->selectOne(self::CONTEXT, [$actor->tenantId, $attemptId, $membership->id])
                ?? throw DomainRefused::notFound())->string('status');
        });
    }

    /** What the signer is asked to accept. */
    public function preview(Actor $actor, string $attemptId): ConsentManifest
    {
        $this->requireUsableMode();

        return Locks::decision($this->database, function () use ($actor, $attemptId): ConsentManifest {
            $installation = $this->servingInstallation();
            $membership = $this->tenancy->requireActiveMembership($actor);

            return $this->manifests->build($installation, $this->eligible($actor, $attemptId, $membership->id, $installation));
        });
    }

    /** @param string $shownSha256 the hash of the manifest the signer saw: nothing else is recorded */
    public function record(Actor $actor, string $attemptId, #[SensitiveParameter] string $shownSha256): void
    {
        $this->requireUsableMode();

        Locks::decision($this->database, function () use ($actor, $attemptId, $shownSha256): void {
            $installation = $this->servingInstallation();
            $membership = $this->tenancy->requireActiveMembership($actor);
            $this->lock($actor, $attemptId, $membership->id);
            // L10, so that the preparation cannot change between the check and the consent.
            $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', [$actor->tenantId, $attemptId]);
            $row = $this->eligible($actor, $attemptId, $membership->id, $installation);
            $manifest = $this->manifests->build($installation, $row);
            if (! hash_equals($manifest->sha256, $shownSha256)) {
                throw DomainRefused::conflict('the manifest changed since it was shown');
            }
            $this->database->insert(
                'INSERT INTO consents (id, tenant_id, attempt_id, restore_epoch, manifest_enc, manifest_sha256, accepted_at) '
                ."VALUES (?, ?, ?, ?, decode(?, 'base64'), ?, clock_timestamp())",
                [(string) Str::uuid7(), $actor->tenantId, $attemptId, $row->int('restore_epoch'),
                    base64_encode($this->encrypter->encryptString($manifest->canonical)), $manifest->sha256],
            );
            $this->database->update(
                "UPDATE signing_attempts SET status = 'awaiting_signature', state_version = state_version + 1 WHERE tenant_id = ? AND id = ?",
                [$actor->tenantId, $attemptId],
            );
            $this->audit->record(AuditEvent::ConsentRecorded, ActorType::User, $attemptId,
                ['manifest_sha256' => $manifest->sha256], $actor->userId, $actor->tenantId);
        });
    }

    public function withdraw(Actor $actor, string $attemptId): void
    {
        Locks::decision($this->database, function () use ($actor, $attemptId): void {
            $membership = $this->tenancy->requireActiveMembership($actor);
            if ($this->lock($actor, $attemptId, $membership->id) !== 'awaiting_signature') {
                throw DomainRefused::conflict('consent cannot be withdrawn now');
            }
            $consent = Row::of($this->database->selectOne(
                'SELECT manifest_sha256 FROM consents WHERE tenant_id = ? AND attempt_id = ? AND withdrawn_at IS NULL FOR NO KEY UPDATE',
                [$actor->tenantId, $attemptId],
            ) ?? throw DomainRefused::conflict('there is no consent to withdraw'));
            $this->database->update('UPDATE consents SET withdrawn_at = clock_timestamp() WHERE tenant_id = ? AND attempt_id = ?',
                [$actor->tenantId, $attemptId]);
            $this->workflow->cancelLocked($actor, $attemptId, 'consent_withdrawn');
            $this->audit->record(AuditEvent::ConsentWithdrawn, ActorType::User, $attemptId,
                ['manifest_sha256' => $consent->string('manifest_sha256')], $actor->userId, $actor->tenantId);
        });
    }

    /** L7 shared, then L8. Only the bound signer finds anything. @return string the attempt status */
    private function lock(Actor $actor, string $attemptId, string $membershipId): string
    {
        $request = $this->database->selectOne(
            'SELECT r.id FROM signing_requests r JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id '
            .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ? FOR SHARE OF r',
            [$actor->tenantId, $attemptId, $membershipId],
        ) ?? throw DomainRefused::notFound();
        $attempt = Row::of($this->database->selectOne(
            'SELECT status FROM signing_attempts WHERE tenant_id = ? AND id = ? AND signing_request_id = ? FOR NO KEY UPDATE',
            [$actor->tenantId, $attemptId, Row::of($request)->string('id')],
        ));

        return $attempt->string('status');
    }

    /** The signing context, only while the attempt may still receive consent. */
    private function eligible(Actor $actor, string $attemptId, string $membershipId, Installation $installation): Row
    {
        $row = Row::of($this->database->selectOne(self::CONTEXT, [$actor->tenantId, $attemptId, $membershipId])
            ?? throw DomainRefused::notFound());
        if ($row->string('status') !== 'awaiting_consent' || $row->bool('integrity_hold') || ! $row->bool('unexpired')
            || $row->string('request_status') !== 'open' || ! $row->bool('preparation_usable')
            || $row->int('restore_epoch') !== $installation->restoreEpoch
            || $row->int('integrity_generation') !== $installation->integrityGeneration) {
            throw DomainRefused::conflict('the attempt cannot receive consent');
        }

        if ($this->engineOutcomes->hasUnclearedIncident($actor->tenantId, $attemptId)) {
            throw DomainRefused::unavailable('an Engine integrity incident is open');
        }

        return $row;
    }

    private function requireUsableMode(): void
    {
        $refusal = $this->operatingMode->modeRefusalReason();
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }
    }

    /** Read inside the decision, after its lock on the row: the epoch and generation it compares cannot move. */
    private function servingInstallation(): Installation
    {
        $installation = $this->identity->current();
        if ($installation->serviceState !== ServiceState::Serving) {
            throw DomainRefused::unavailable('the installation is recovering');
        }

        return $installation;
    }
}
