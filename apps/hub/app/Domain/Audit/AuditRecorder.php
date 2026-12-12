<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Audit;

use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;

/**
 * Writes an audit event in the transaction of the change it records (plan §5.1, §18.2). Details are a closed list
 * of identifiers, codes and hashes: anything else is refused here and by the database, so that no token, claim,
 * manifest, certificate subject or label can reach the log.
 */
final readonly class AuditRecorder
{
    /** The subset of the database's allow-list that this build writes. */
    private const array DETAILS = ['kid', 'reason', 'environment', 'attempt_id', 'manifest_sha256', 'count', 'cutoff', 'kind', 'incident_key', 'restore_epoch', 'recovery_id', 'phase', 'jti', 'claims_sha256', 'authorization_id', 'source_prefix'];

    public function __construct(private Connection $database) {}

    /** @param array<string, string|int> $details */
    public function record(
        AuditEvent $event,
        ActorType $actor,
        ?string $targetId = null,
        array $details = [],
        ?string $actorId = null,
        ?string $tenantId = null,
        string $result = 'success',
        ?string $errorCode = null,
        bool $incidentTarget = false,
        ?string $targetType = null,
    ): void {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an audit event is written in the transaction of its change');
        }
        foreach ($details as $name => $value) {
            if (! in_array($name, self::DETAILS, true) || (is_string($value) && preg_match($name === 'source_prefix' ? '#\A[0-9a-f.:]{1,45}/(24|48)\z#' : '/\A[A-Za-z0-9._:+-]{1,64}\z/', $value) !== 1)) {
                throw new InvalidArgumentException('audit detail not allowed');
            }
        }
        if (! in_array($result, ['success', 'refused', 'unknown'], true) || ($errorCode !== null && preg_match('/\A[A-Z_]{1,64}\z/', $errorCode) !== 1)) {
            throw new InvalidArgumentException('audit result not allowed');
        }
        // No foreign key protects the tenant, so the writer does.
        if ($tenantId !== null && $this->database->selectOne('SELECT 1 FROM tenants WHERE id = ?', [$tenantId]) === null) {
            throw new InvalidArgumentException('unknown tenant');
        }
        $this->database->insert(
            'INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, target_type, target_id, result, error_code, correlation_id, details) '
            .'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$tenantId, $actor->value, $actorId, $event->value, $targetType ?? ($incidentTarget ? 'incident' : $event->target()), $targetId, $result, $errorCode, (string) Str::uuid7(),
                json_encode((object) $details, JSON_THROW_ON_ERROR)],
        );
    }
}
