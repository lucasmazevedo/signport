<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\PublicApi\InstallationSecrets;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * The delivery of an App invitation, for the outbox worker alone: it asks no actor and returns a working link, so no
 * request of a person may reach it (pinned by the architecture tests).
 */
final readonly class InvitationDelivery
{
    public function __construct(private Connection $database, private InstallationSecrets $secrets, private Invitations $invitations) {}

    /**
     * The address and a fresh link, or null when there is nothing left to invite to. A repeated delivery replaces the
     * link, so only the newest e-mail works.
     *
     * @return array{email: string, url: string}|null
     */
    public function deliver(string $tenantId, string $requestId): ?array
    {
        return Locks::decision($this->database, function () use ($tenantId, $requestId): ?array {
            $this->database->selectOne('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenantId, $requestId]);
            $found = $this->database->selectOne(
                'SELECT a.signer_email_sealed FROM application_signing_requests a '
                .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.request_id '
                ."JOIN tenants t ON t.id = a.tenant_id AND t.status = 'active' "
                .'JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
                .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id AND d.archived_at IS NULL '
                ."WHERE a.tenant_id = ? AND a.request_id = ? AND a.created_by_user_id IS NOT NULL AND r.status = 'awaiting_signer' "
                .'AND a.expires_at > clock_timestamp()',
                [$tenantId, $requestId],
            );
            if ($found === null) {
                return null;
            }

            return ['email' => $this->secrets->open(Row::of($found)->string('signer_email_sealed')),
                'url' => $this->invitations->replace($tenantId, $requestId)['signing_url']];
        });
    }
}
