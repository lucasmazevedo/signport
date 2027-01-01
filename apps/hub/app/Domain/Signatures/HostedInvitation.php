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
use App\Domain\PublicApi\InstallationSecrets;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use SensitiveParameter;

/**
 * The invited person's side of a signing link (MVP-4a). Holding the link proves nothing but possession: it shows no
 * document and authorizes no signature. Accepting it takes a signed-in account whose verified address is the intended
 * one, and only binds that person's membership to that one request. The token itself never gets here: its SHA-256 does.
 */
final readonly class HostedInvitation
{
    public const string USABLE = 'usable';

    public const string EXPIRED = 'expired';

    /** Unknown, replaced, accepted by someone, cancelled or no longer eligible: told apart by nobody. */
    public const string INVALID = 'invalid';

    private const string INVITATION = 'SELECT r.tenant_id, r.status, r.purpose_code, a.application_id, encode(a.signer_email_hmac, \'hex\') AS signer_email_hmac, '
        ."a.expires_at <= clock_timestamp() AS expired, to_char(a.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at "
        .'FROM signing_invitations i '
        .'JOIN application_signing_requests a ON a.tenant_id = i.tenant_id AND a.request_id = i.request_id '
        .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.request_id '
        ."JOIN tenants t ON t.id = r.tenant_id AND t.status = 'active' "
        .'JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
        .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id AND d.archived_at IS NULL '
        .'LEFT JOIN applications p ON p.tenant_id = a.tenant_id AND p.id = a.application_id '
        ."WHERE r.id = ? AND i.token_sha256 = decode(?, 'hex') AND i.revoked_at IS NULL AND i.claimed_at IS NULL "
        ."AND r.status = 'awaiting_signer' AND (a.application_id IS NULL OR p.status = 'active')";

    public function __construct(
        private Connection $database,
        private InstallationSecrets $secrets,
        private AuditRecorder $audit,
        private OperatingMode $operatingMode,
    ) {}

    /** What may be said to whoever holds the link. */
    public function state(string $requestId, #[SensitiveParameter] string $tokenSha256): string
    {
        $found = $this->find($requestId, $tokenSha256);

        return $found === null ? self::INVALID : ($found->bool('expired') ? self::EXPIRED : self::USABLE);
    }

    /**
     * What a signed-in holder may see before accepting: the purpose and the deadline, and only when the invitation is
     * for their verified address. Another account learns only that it is not theirs.
     *
     * @return array{state: string, forYou: bool, purpose: ?string, expiresAt: ?string}
     */
    public function preview(string $userId, string $requestId, #[SensitiveParameter] string $tokenSha256): array
    {
        $found = $this->find($requestId, $tokenSha256);
        if ($found === null || $found->bool('expired')) {
            return ['state' => $found === null ? self::INVALID : self::EXPIRED, 'forYou' => false, 'purpose' => null, 'expiresAt' => null];
        }
        $email = $this->verifiedEmail($userId, lock: false);
        $forYou = $email !== null && hash_equals($found->string('signer_email_hmac'), $this->emailHmac($email));

        return ['state' => self::USABLE, 'forYou' => $forYou,
            'purpose' => $forYou ? (Purpose::tryFrom($found->string('purpose_code'))?->label() ?? 'Assinatura') : null,
            'expiresAt' => $forYou ? $found->string('expires_at') : null];
    }

    /**
     * Accepts the invitation, once, in one transaction. A second submission by the same person finds the request already
     * theirs. Every other refusal is "not found".
     *
     * @throws DomainRefused
     */
    public function claim(string $userId, string $requestId, #[SensitiveParameter] string $tokenSha256): void
    {
        $refusal = $this->operatingMode->capabilityRefusalReason(Capability::Requests);
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }
        $this->requireUuid($requestId);

        Locks::decision($this->database, function () use ($userId, $requestId, $tokenSha256): void {
            // Tenant, user, membership, application, request, document, invitation: the order of the domain, with the
            // request before the invitation as cancellation and link replacement take it.
            $tenantId = Row::of($this->database->selectOne(
                'SELECT tenant_id FROM signing_requests WHERE id = ?', [$requestId],
            ) ?? throw DomainRefused::notFound())->string('tenant_id');
            $this->database->selectOne("SELECT 1 FROM tenants WHERE id = ? AND status = 'active' FOR SHARE", [$tenantId]) ?? throw DomainRefused::notFound();
            $email = $this->verifiedEmail($userId, lock: true) ?? throw DomainRefused::notFound();
            $invited = Row::of($this->database->selectOne(
                'SELECT application_id, encode(signer_email_hmac, \'hex\') AS signer_email_hmac FROM application_signing_requests WHERE tenant_id = ? AND request_id = ?',
                [$tenantId, $requestId],
            ) ?? throw DomainRefused::notFound());
            if (! hash_equals($invited->string('signer_email_hmac'), $this->emailHmac($email))) {
                throw DomainRefused::notFound();
            }
            // A new person gets a seat that only signs; an existing membership keeps its role, and a revoked one stays
            // revoked: accepting an invitation never restores access that was taken away. A refusal below rolls it back.
            $this->database->insert(
                "INSERT INTO tenant_memberships (id, tenant_id, user_id, role, status) VALUES (?, ?, ?, 'signer', 'active') ON CONFLICT (tenant_id, user_id) DO NOTHING",
                [(string) Str::uuid7(), $tenantId, $userId],
            );
            $membership = Row::of($this->database->selectOne(
                "SELECT id FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? AND status = 'active' FOR SHARE",
                [$tenantId, $userId],
            ) ?? throw DomainRefused::notFound())->string('id');
            $application = $invited->nullableString('application_id');
            if ($application !== null) {
                $this->database->selectOne("SELECT 1 FROM applications WHERE tenant_id = ? AND id = ? AND status = 'active' FOR SHARE", [$tenantId, $application])
                    ?? throw DomainRefused::notFound();
            }
            $request = Row::of($this->database->selectOne(
                'SELECT status, signer_membership_id, document_version_id FROM signing_requests WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE',
                [$tenantId, $requestId],
            ) ?? throw DomainRefused::notFound());
            if ($request->string('status') === 'open' && $request->nullableString('signer_membership_id') === $membership) {
                return;
            }
            $this->database->selectOne(
                'SELECT 1 FROM documents d JOIN document_versions v ON v.tenant_id = d.tenant_id AND v.document_id = d.id '
                .'WHERE v.tenant_id = ? AND v.id = ? AND v.immutable_at IS NOT NULL AND d.archived_at IS NULL FOR SHARE OF d',
                [$tenantId, $request->string('document_version_id')],
            ) ?? throw DomainRefused::notFound();
            // Read again after the locks, with the clock of this statement: deadline, replacement and cancellation.
            $current = $this->find($requestId, $tokenSha256);
            if ($current === null || $current->bool('expired')) {
                throw DomainRefused::notFound();
            }
            $claimed = $this->database->update(
                "UPDATE signing_invitations SET claimed_at = clock_timestamp() WHERE tenant_id = ? AND request_id = ? AND token_sha256 = decode(?, 'hex') "
                .'AND revoked_at IS NULL AND claimed_at IS NULL',
                [$tenantId, $requestId, $tokenSha256],
            );
            if ($claimed !== 1) {
                throw DomainRefused::notFound();
            }
            $this->database->update(
                "UPDATE signing_requests SET status = 'open', signer_membership_id = ? WHERE tenant_id = ? AND id = ?",
                [$membership, $tenantId, $requestId],
            );
            $this->audit->record(AuditEvent::SigningRequestSignerClaimed, ActorType::User, $requestId, [], $userId, $tenantId);
        });
    }

    private function find(string $requestId, #[SensitiveParameter] string $tokenSha256): ?Row
    {
        $this->requireUuid($requestId);
        if (preg_match('/\A[0-9a-f]{64}\z/', $tokenSha256) !== 1) {
            return null;
        }
        $row = $this->database->selectOne(self::INVITATION, [$requestId, $tokenSha256]);

        return $row === null ? null : Row::of($row);
    }

    private function verifiedEmail(string $userId, bool $lock): ?string
    {
        $row = $this->database->selectOne(
            "SELECT email FROM users WHERE id = ? AND status = 'active' AND email_verified_at IS NOT NULL".($lock ? ' FOR SHARE' : ''),
            [$userId],
        );

        return $row === null ? null : mb_strtolower(Row::of($row)->string('email'));
    }

    private function emailHmac(string $email): string
    {
        return $this->secrets->hmac('signer-email', $email);
    }

    private function requireUuid(string $id): void
    {
        if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $id) !== 1) {
            throw DomainRefused::notFound();
        }
    }
}
