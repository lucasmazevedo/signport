<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * Derives who acts from the authenticated user and the attempt: the tenant is never taken from the client. Finds
 * something only for the bound signer (plan §11 step 1); whether that signer is still active is decided under locks.
 */
final readonly class AttemptSigner
{
    public function __construct(private Connection $database) {}

    /** @return array{string, string, string} tenant id, membership id, signing request id */
    public function of(string $userId, string $attemptId): array
    {
        $found = $this->database->selectOne(
            'SELECT a.tenant_id, m.id AS membership_id, a.signing_request_id FROM signing_attempts a '
            .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
            .'JOIN tenant_memberships m ON m.tenant_id = r.tenant_id AND m.id = r.signer_membership_id '
            .'WHERE a.id = ? AND m.user_id = ?',
            [$attemptId, $userId],
        ) ?? throw DomainRefused::notFound();
        $row = Row::of($found);

        return [$row->string('tenant_id'), $row->string('membership_id'), $row->string('signing_request_id')];
    }
}
