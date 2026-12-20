<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use App\Domain\Documents\ApplicationIdentity;
use App\Domain\DomainRefused;
use Illuminate\Database\Connection;
use LogicException;

/**
 * What an application may still do, decided in the transaction of the operation. Everything the authentication relied
 * on is read again under FOR SHARE, in the order tenant, user, membership, application, credential (the order of the
 * Console's changes), so that a revocation, a disabling or a suspension either waits for the operation or refuses it.
 */
final readonly class ApplicationAccess
{
    public function __construct(private Connection $database) {}

    /** @throws DomainRefused forbidden */
    public function require(ApplicationIdentity $who, Scope $scope): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an application is authorized in the transaction of its operation');
        }
        $tenant = $this->database->selectOne(
            "SELECT 1 FROM tenants WHERE id = ? AND kind = 'personal' AND status = 'active' FOR SHARE",
            [$who->tenantId],
        );
        // The owner's state may refuse, never grant.
        $owner = $this->database->selectOne(
            "SELECT 1 FROM users WHERE id = (SELECT owner_user_id FROM tenants WHERE id = ?) AND status = 'active' FOR SHARE",
            [$who->tenantId],
        );
        $membership = $this->database->selectOne(
            "SELECT 1 FROM tenant_memberships WHERE tenant_id = ? AND user_id = (SELECT owner_user_id FROM tenants WHERE id = ?)
             AND role = 'admin' AND status = 'active' AND developer_access FOR SHARE",
            [$who->tenantId, $who->tenantId],
        );
        $application = $this->database->selectOne(
            "SELECT 1 FROM applications WHERE tenant_id = ? AND id = ? AND status = 'active' AND environment = 'sandbox' FOR SHARE",
            [$who->tenantId, $who->applicationId],
        );
        $credential = $this->database->selectOne(
            "SELECT 1 FROM application_credentials WHERE tenant_id = ? AND application_id = ? AND id = ? AND status = 'active'
             AND environment = 'sandbox' AND (expires_at IS NULL OR expires_at > clock_timestamp()) AND ? = ANY (scopes) FOR SHARE",
            [$who->tenantId, $who->applicationId, $who->credentialId, $scope->value],
        );
        if ($tenant === null || $owner === null || $membership === null || $application === null || $credential === null) {
            throw DomainRefused::forbidden();
        }
    }
}
