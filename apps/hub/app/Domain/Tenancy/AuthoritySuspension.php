<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Tenancy;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\LocalAuthorization\AuthorizationRevocation;
use App\Domain\LocalAuthorization\AuthorizationRevocationReason;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * Suspends a user or a tenant, or revokes a membership (plan §13.1, §12.3). The status commits first and every
 * decision made after it refuses; the authorizations already issued are then revoked, one attempt at a time. It
 * only reduces trust, so it works in any operating mode, and repeating it finishes an interrupted run.
 */
final readonly class AuthoritySuspension
{
    private const array KINDS = [
        'user' => ['users', 'suspended', 'm.user_id'],
        'tenant' => ['tenants', 'suspended', 'm.tenant_id'],
        'membership' => ['tenant_memberships', 'revoked', 'm.id'],
    ];

    public function __construct(
        private Connection $database,
        private AuthorizationRevocation $authorizations,
        private AuditRecorder $audit,
    ) {}

    /** @return int how many attempts had their issued authorization revoked */
    public function suspend(string $kind, string $id): int
    {
        [$table, $status, $column] = self::KINDS[$kind] ?? throw DomainRefused::notFound();

        Locks::decision($this->database, function () use ($kind, $id, $table, $status): void {
            $columns = $kind === 'membership' ? 'status, tenant_id' : 'status';
            $row = Row::of($this->database->selectOne("SELECT $columns FROM $table WHERE id = ? FOR NO KEY UPDATE", [$id])
                ?? throw DomainRefused::notFound());
            if ($row->string('status') === $status) {
                return;
            }
            $this->database->update("UPDATE $table SET status = ? WHERE id = ?", [$status, $id]);
            $tenantId = match ($kind) {
                'tenant' => $id,
                'membership' => $row->string('tenant_id'),
                default => null,
            };
            $this->audit->record(AuditEvent::AuthoritySuspended, ActorType::Operator, $id, [], null, $tenantId, targetType: $kind);
        });

        $due = $this->database->select(
            'SELECT DISTINCT l.tenant_id, l.attempt_id FROM local_authorizations l '
            .'JOIN signing_attempts a ON a.tenant_id = l.tenant_id AND a.id = l.attempt_id '
            .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
            .'JOIN tenant_memberships m ON m.tenant_id = r.tenant_id AND m.id = r.signer_membership_id '
            ."WHERE l.status = 'issued' AND $column = ?",
            [$id],
        );
        foreach ($due as $found) {
            $row = Row::of($found);
            Locks::decision($this->database, function () use ($row): void {
                $scope = [$row->string('tenant_id'), $row->string('attempt_id')];
                $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', $scope);
                $this->authorizations->ofAttempt($scope[0], $scope[1], AuthorizationRevocationReason::AuthorityRevoked, ActorType::Operator, null);
            });
        }

        return count($due);
    }
}
