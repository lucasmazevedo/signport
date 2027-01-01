<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Accounts\AccountInvalid;
use App\Domain\Accounts\Credentials;
use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Finalization\ResultState;
use App\Domain\Installation\Capability;
use App\Domain\Installation\OperatingMode;
use App\Domain\PublicApi\Entitlements;
use App\Domain\PublicApi\InstallationSecrets;
use App\Domain\PublicApi\SigningRequests;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Outbox\Outbox;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use SensitiveParameter;

/**
 * "Solicitar assinatura": the owner of a document invites one other person to sign one exact version. It is the
 * invitation of the public API with a person as its origin, delivered by e-mail through the outbox. The link is made
 * only when the e-mail is sent, so neither the outbox nor the database holds it.
 */
final readonly class SentRequests
{
    public const string MAIL_INVITATION = 'signing.invitation_email';

    public const array LIFETIME_DAYS = [1, 7, 30];

    private const string SENT = 'SELECT r.id, r.status, r.purpose_code, v.version_number, d.file_name, a.signer_email_sealed, '
        ."a.expires_at <= clock_timestamp() AS expired, to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at, "
        ."to_char(a.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at, "
        .'EXISTS (SELECT 1 FROM signing_attempts s WHERE s.tenant_id = r.tenant_id AND s.signing_request_id = r.id '
        ."AND s.status NOT IN ('failed', 'cancelled', 'expired', 'signed')) AS active "
        .', f.state AS finalization, l.status AS attempt_raw, l.failure_code AS attempt_failure '
        .'FROM application_signing_requests a '
        .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.request_id '
        .'LEFT JOIN LATERAL (SELECT id, status, failure_code FROM signing_attempts WHERE tenant_id = r.tenant_id AND signing_request_id = r.id ORDER BY id DESC LIMIT 1) l ON true '
        .'LEFT JOIN signing_finalizations f ON f.tenant_id = r.tenant_id AND f.attempt_id = l.id '
        .'JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
        .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
        .'WHERE a.tenant_id = ? AND a.created_by_user_id = ?';

    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private InstallationSecrets $secrets,
        private Entitlements $entitlements,
        private SigningRequests $requests,
        private Outbox $outbox,
        private AuditRecorder $audit,
        private OperatingMode $operatingMode,
    ) {}

    /**
     * A second submission of the same form (same version, address and purpose, still waiting) finds the first request.
     *
     * @return string the request id
     *
     * @throws AccountInvalid for input the person can fix
     */
    public function invite(Actor $actor, string $documentId, int $versionNumber, #[SensitiveParameter] string $email, Purpose $purpose, int $days): string
    {
        $email = mb_strtolower(Credentials::email($email));
        if (! in_array($days, self::LIFETIME_DAYS, true)) {
            throw new AccountInvalid(['days' => 'Escolha um prazo da lista.']);
        }
        $this->requireUsableMode();

        return Locks::decision($this->database, function () use ($actor, $documentId, $versionNumber, $email, $purpose, $days): string {
            $this->tenancy->requireLibraryAccess($actor);
            $own = $this->database->selectOne('SELECT email FROM users WHERE id = ?', [$actor->userId]);
            if (mb_strtolower(Row::of($own)->string('email')) === $email) {
                throw new AccountInvalid(['email' => 'Para assinar você mesmo, use "Assinar este documento".']);
            }
            if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $documentId) !== 1) {
                throw DomainRefused::notFound();
            }
            $version = Row::of($this->database->selectOne(
                'SELECT v.id, d.archived_at FROM document_versions v JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
                .'WHERE v.tenant_id = ? AND v.document_id = ? AND v.version_number = ? AND v.immutable_at IS NOT NULL FOR SHARE OF d',
                [$actor->tenantId, $documentId, $versionNumber],
            ) ?? throw DomainRefused::notFound());
            if ($version->nullableString('archived_at') !== null) {
                throw DomainRefused::conflict('the document is archived');
            }
            $hmac = $this->secrets->hmac('signer-email', $email);
            // One submission of this invitation at a time, so that two find one request.
            $this->database->select('SELECT pg_advisory_xact_lock(hashtextextended(?, 0))', ["invite|{$actor->tenantId}|{$version->string('id')}|$hmac"]);
            $existing = $this->database->selectOne(
                'SELECT r.id FROM application_signing_requests a JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.request_id '
                ."WHERE a.tenant_id = ? AND a.created_by_user_id = ? AND r.document_version_id = ? AND a.signer_email_hmac = decode(?, 'hex') "
                ."AND r.purpose_code = ? AND r.status = 'awaiting_signer' AND a.expires_at > clock_timestamp() LIMIT 1",
                [$actor->tenantId, $actor->userId, $version->string('id'), $hmac, $purpose->value],
            );
            if ($existing !== null) {
                return Row::of($existing)->string('id');
            }
            $id = (string) Str::uuid7();
            $this->database->insert(
                'INSERT INTO signing_requests (id, tenant_id, document_version_id, signer_membership_id, purpose_code, policy, status) '
                ."VALUES (?, ?, ?, NULL, ?, 'icpbr-pades-rb', 'awaiting_signer')",
                [$id, $actor->tenantId, $version->string('id'), $purpose->value],
            );
            $this->database->insert(
                'INSERT INTO application_signing_requests (request_id, tenant_id, created_by_user_id, signer_email_sealed, signer_email_hmac, expires_at) '
                ."VALUES (?, ?, ?, ?, decode(?, 'hex'), clock_timestamp() + make_interval(days => ?))",
                [$id, $actor->tenantId, $actor->userId, $this->secrets->seal($email), $hmac, $days],
            );
            $this->entitlements->reserve($actor->tenantId, $id);
            $this->audit->record(AuditEvent::SigningRequestCreated, ActorType::User, $id, [], $actor->userId, $actor->tenantId);
            $this->enqueue($actor->tenantId, $id, "invite:$id");

            return $id;
        });
    }

    /** A new e-mail with a new link; the earlier link stops working when it is sent. */
    public function resend(Actor $actor, string $requestId): void
    {
        $this->requireUsableMode();
        Locks::decision($this->database, function () use ($actor, $requestId): void {
            $request = $this->row($actor, $requestId);
            if ($request->string('status') !== 'awaiting_signer' || $request->bool('expired')) {
                throw DomainRefused::conflict('the request no longer waits for its signer');
            }
            $this->enqueue($actor->tenantId, $requestId, "invite:$requestId:".intdiv(time(), 60));
        });
    }

    public function cancel(Actor $actor, string $requestId): void
    {
        $this->requests->cancelFromApp($actor, $requestId);
    }

    public function find(Actor $actor, string $requestId): OutgoingRequest
    {
        return Locks::decision($this->database, fn (): OutgoingRequest => $this->shape($this->row($actor, $requestId)));
    }

    /** @return list<OutgoingRequest> newest first */
    public function all(Actor $actor, int $limit = 200): array
    {
        return Locks::decision($this->database, function () use ($actor, $limit): array {
            $this->tenancy->requireLibraryAccess($actor);
            $rows = $this->database->select(self::SENT.' ORDER BY r.id DESC LIMIT '.max(1, min(500, $limit)), [$actor->tenantId, $actor->userId]);

            return array_values(array_map(fn (mixed $row): OutgoingRequest => $this->shape(Row::of($row)), $rows));
        });
    }

    /** The key makes the first e-mail single and a resend at most one per minute: a double click sends one. */
    private function enqueue(string $tenantId, string $requestId, string $key): void
    {
        $this->outbox->enqueue(self::MAIL_INVITATION, $key, ['tenant_id' => $tenantId, 'request_id' => $requestId]);
    }

    private function row(Actor $actor, string $requestId): Row
    {
        $this->tenancy->requireLibraryAccess($actor);
        if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $requestId) !== 1) {
            throw DomainRefused::notFound();
        }

        return Row::of($this->database->selectOne(self::SENT.' AND r.id = ?', [$actor->tenantId, $actor->userId, $requestId])
            ?? throw DomainRefused::notFound());
    }

    private function shape(Row $row): OutgoingRequest
    {
        $status = $row->string('status');
        if ($row->bool('expired') && ! $row->bool('active') && in_array($status, ['awaiting_signer', 'open'], true)) {
            $status = 'expired';
        }

        return new OutgoingRequest(
            $row->string('id'), $row->string('file_name'), $row->int('version_number'),
            Purpose::tryFrom($row->string('purpose_code'))?->label() ?? 'Assinatura', $status,
            $this->secrets->open($row->string('signer_email_sealed')), $row->string('created_at'), $row->string('expires_at'),
            ResultState::of($row->string('status'), $status === 'expired', $row->nullableString('attempt_raw'), $row->nullableString('attempt_failure'), $row->nullableString('finalization')),
        );
    }

    private function requireUsableMode(): void
    {
        $refusal = $this->operatingMode->capabilityRefusalReason(Capability::Requests);
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }
    }
}
