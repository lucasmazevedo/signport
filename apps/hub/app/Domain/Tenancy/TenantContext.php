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
            "SELECT id, role FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? AND status = 'active' FOR SHARE",
            [$actor->tenantId, $actor->userId],
        );
        if ($tenant === null || $user === null || $membership === null) {
            throw DomainRefused::notFound();
        }

        $row = Row::of($membership);

        return new Membership($row->string('id'), $actor->tenantId, $actor->userId, $row->string('role'));
    }

    /**
     * Whoever may see a tenant's document library: its summaries, counts, search, every version and every request.
     * A membership that only signs (role `signer`) is an invitation to one request, not a seat in the tenant: it is
     * answered exactly as a stranger is, and reaches its own request only through SignerAccess.
     */
    public function requireLibraryAccess(Actor $actor): Membership
    {
        $membership = $this->requireActiveMembership($actor);

        return $membership->role === 'admin' ? $membership : throw DomainRefused::notFound();
    }

    /**
     * The minimal permission policy (plan D-A05, F6): only a tenant administrator publishes document versions and
     * creates signing requests. Signing itself is bound to the request's signer, whatever the role.
     */
    public function requireAdministrator(Actor $actor): Membership
    {
        $membership = $this->requireActiveMembership($actor);

        return $membership->role === 'admin' ? $membership : throw DomainRefused::forbidden();
    }
}
