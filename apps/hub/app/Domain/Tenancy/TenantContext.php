<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Tenancy;

use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * Active tenant, user and membership, read with FOR SHARE in lock order L4, L5, L6, so that a suspension cannot
 * commit between this check and the decision that relies on it.
 */
final readonly class TenantContext
{
    public function __construct(private Connection $database) {}

    /** Inside a transaction. */
    public function requireActiveMembership(Actor $actor): Membership
    {
        $tenant = $this->database->selectOne("SELECT 1 FROM tenants WHERE id = ? AND status = 'active' FOR SHARE", [$actor->tenantId]);
        $user = $this->database->selectOne("SELECT 1 FROM users WHERE id = ? AND status = 'active' FOR SHARE", [$actor->userId]);
        $membership = $this->database->selectOne(
            "SELECT id FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? AND status = 'active' FOR SHARE",
            [$actor->tenantId, $actor->userId],
        );
        if ($tenant === null || $user === null || $membership === null) {
            throw DomainRefused::notFound();
        }

        return new Membership(Row::of($membership)->string('id'), $actor->tenantId, $actor->userId);
    }
}
