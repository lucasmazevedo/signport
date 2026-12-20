<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * Developer access (MVP-3): an explicit, audited switch of the workspace administrator. Without it the Console offers
 * nothing but this switch, and no application or credential can be made. The workspace is always derived from the
 * signed-in user; no request value names a tenant, a role or a membership.
 */
final readonly class DeveloperAccess
{
    public function __construct(private Connection $database, private AuditRecorder $audit) {}

    /** The context of a user whose personal workspace is active, administered by them and has developer access on. */
    public function contextOf(string $userId): ?DeveloperContext
    {
        $row = $this->database->selectOne(
            "SELECT t.id FROM tenants t JOIN tenant_memberships m ON m.tenant_id = t.id AND m.user_id = t.owner_user_id
             WHERE t.owner_user_id = ? AND t.kind = 'personal' AND t.status = 'active'
               AND m.role = 'admin' AND m.status = 'active' AND m.developer_access",
            [$userId],
        );

        return $row === null ? null : new DeveloperContext(Row::of($row)->string('id'), $userId);
    }

    /**
     * The one thing a suspended workspace's owner still does: take credentials away. Same person, same membership and
     * developer access; only the workspace's suspension is tolerated, and nothing but revocation accepts this context.
     */
    public function revocationContextOf(string $userId): ?DeveloperContext
    {
        $row = $this->database->selectOne(
            "SELECT t.id FROM tenants t JOIN tenant_memberships m ON m.tenant_id = t.id AND m.user_id = t.owner_user_id
             WHERE t.owner_user_id = ? AND t.kind = 'personal' AND t.status IN ('active', 'suspended')
               AND m.role = 'admin' AND m.status = 'active' AND m.developer_access",
            [$userId],
        );

        return $row === null ? null : new DeveloperContext(Row::of($row)->string('id'), $userId);
    }

    /** Whether the user may switch developer access on: the administrator of an active personal workspace. */
    public function mayActivate(string $userId): bool
    {
        return $this->database->selectOne(
            "SELECT 1 FROM tenants t JOIN tenant_memberships m ON m.tenant_id = t.id AND m.user_id = t.owner_user_id
             WHERE t.owner_user_id = ? AND t.kind = 'personal' AND t.status = 'active' AND m.role = 'admin' AND m.status = 'active'",
            [$userId],
        ) !== null;
    }

    /**
     * Inside the transaction of a change that was allowed by contextOf(): reads again, under row locks in the order
     * tenant, user, membership, everything it relied on, so that a suspension, a deactivation or the removal of developer
     * access either waits for this change or is seen by it. $serializeWorkspace takes the tenant row for update, for a
     * change that must count the workspace's rows. $evenSuspended is for revocation only.
     *
     * @throws DomainRefused forbidden
     */
    public function requireStill(DeveloperContext $context, bool $serializeWorkspace = false, bool $evenSuspended = false): void
    {
        $tenant = $this->database->selectOne(
            "SELECT 1 FROM tenants WHERE id = ? AND owner_user_id = ? AND kind = 'personal' AND status IN ('active', ?) ".($serializeWorkspace ? 'FOR NO KEY UPDATE' : 'FOR SHARE'),
            [$context->tenantId, $context->userId, $evenSuspended ? 'suspended' : 'active'],
        );
        $user = $this->database->selectOne("SELECT 1 FROM users WHERE id = ? AND status = 'active' FOR SHARE", [$context->userId]);
        $membership = $this->database->selectOne(
            "SELECT 1 FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? AND role = 'admin' AND status = 'active' AND developer_access FOR SHARE",
            [$context->tenantId, $context->userId],
        );
        if ($tenant === null || $user === null || $membership === null) {
            throw DomainRefused::forbidden();
        }
    }

    /**
     * Switches it on, once. True when this call changed it, false when it was already on (no second audit event).
     *
     * @throws DomainRefused forbidden when the user does not administer an active personal workspace
     */
    public function activate(string $userId): bool
    {
        return $this->database->transaction(function () use ($userId): bool {
            $row = $this->database->selectOne(
                "SELECT t.id AS tenant_id, m.developer_access FROM tenants t
                 JOIN users u ON u.id = t.owner_user_id
                 JOIN tenant_memberships m ON m.tenant_id = t.id AND m.user_id = t.owner_user_id
                 WHERE t.owner_user_id = ? AND t.kind = 'personal' AND t.status = 'active' AND u.status = 'active'
                   AND m.role = 'admin' AND m.status = 'active'
                 FOR SHARE OF t, u FOR NO KEY UPDATE OF m",
                [$userId],
            );
            if ($row === null) {
                throw DomainRefused::forbidden();
            }
            $found = Row::of($row);
            if ($found->bool('developer_access')) {
                return false;
            }
            $tenantId = $found->string('tenant_id');
            $this->database->update('UPDATE tenant_memberships SET developer_access = true WHERE tenant_id = ? AND user_id = ?', [$tenantId, $userId]);
            $this->audit->record(AuditEvent::WorkspaceDeveloperAccessChanged, ActorType::User, $tenantId, ['kind' => 'activated'], actorId: $userId, tenantId: $tenantId);

            return true;
        });
    }
}
