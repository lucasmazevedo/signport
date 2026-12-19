<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Accounts;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use LogicException;

/** The personal workspace: an ordinary tenant owned by one user, with that user as its administrator. */
final readonly class Workspaces
{
    public const string DEFAULT_LABEL = 'Documento';

    public function __construct(private Connection $database, private AuditRecorder $audit) {}

    /**
     * Provisions the workspace of a user, once. The unique owner makes a repeated or concurrent call a no-op, so the
     * tenant, the membership and the default label exist together or not at all. Runs in the caller's transaction.
     */
    public function provisionPersonal(string $userId): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('a workspace is provisioned in the transaction of its cause');
        }
        $tenant = $this->database->selectOne(
            "INSERT INTO tenants (name, status, kind, owner_user_id) VALUES ('Espaço pessoal', 'active', 'personal', ?) ON CONFLICT (owner_user_id) DO NOTHING RETURNING id",
            [$userId],
        );
        if ($tenant === null) {
            return;
        }
        $tenantId = Row::of($tenant)->string('id');
        $this->database->insert("INSERT INTO tenant_memberships (tenant_id, user_id, role, status) VALUES (?, ?, 'admin', 'active')", [$tenantId, $userId]);
        $this->database->insert('INSERT INTO document_type_labels (tenant_id, label) VALUES (?, ?)', [$tenantId, self::DEFAULT_LABEL]);
        $this->audit->record(AuditEvent::WorkspaceProvisioned, ActorType::System, $tenantId, tenantId: $tenantId);
    }

    /** @return array{id: string, name: string, developer_access: bool}|null the personal workspace of an active user */
    public function personalOf(string $userId): ?array
    {
        $row = $this->database->selectOne(
            "SELECT t.id, t.name, m.developer_access FROM tenants t JOIN tenant_memberships m ON m.tenant_id = t.id AND m.user_id = t.owner_user_id
             WHERE t.owner_user_id = ? AND t.kind = 'personal' AND t.status = 'active' AND m.status = 'active'",
            [$userId],
        );
        if ($row === null) {
            return null;
        }
        $found = Row::of($row);

        return ['id' => $found->string('id'), 'name' => $found->string('name'), 'developer_access' => $found->bool('developer_access')];
    }
}
