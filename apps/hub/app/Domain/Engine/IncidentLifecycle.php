<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Infrastructure\Cryptography\Sealing\Uuid;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

final readonly class IncidentLifecycle
{
    public function __construct(private Connection $database, private AuditRecorder $audit) {}

    public function advance(string $id, string $action, string $operator, ?string $resolution, bool $remediated): void
    {
        if (! Uuid::isCanonical($id) || preg_match('/\A[A-Za-z0-9._-]{1,64}\z/', $operator) !== 1) {
            throw DomainRefused::conflict('invalid incident or operator identifier');
        }
        [$previous, $next, $event] = match ($action) {
            'ack' => ['open', 'acknowledged', AuditEvent::EngineIncidentAcknowledged],
            'investigate' => ['acknowledged', 'investigating', AuditEvent::EngineIncidentInvestigating],
            'resolve' => ['investigating', 'resolved', AuditEvent::EngineIncidentResolved],
            'clear' => ['resolved', 'cleared', AuditEvent::EngineIncidentCleared],
            default => throw DomainRefused::conflict('unknown incident action'),
        };
        if ($next === 'resolved' && ($resolution === null || trim($resolution) === '' || strlen($resolution) > 1024)) {
            throw DomainRefused::conflict('record a resolution of at most 1024 bytes');
        }

        // These scope and identity fields are immutable. The parent lock precedes the status read.
        $incident = Row::of($this->database->selectOne(
            'SELECT tenant_id, attempt_id, scope, incident_key FROM engine_integrity_incidents WHERE id = ?',
            [$id],
        ) ?? throw DomainRefused::notFound());
        $global = $incident->string('scope') === 'global';
        Locks::decision($this->database, function () use ($incident, $global, $id, $previous, $next, $event, $operator, $resolution, $remediated): void {
            $tenant = $incident->nullableString('tenant_id');
            if (! $global) {
                $this->database->selectOne('SELECT id FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [
                    $tenant, $incident->string('attempt_id'),
                ]) ?? throw DomainRefused::notFound();
            } elseif ($next === 'cleared' && ! $remediated) {
                throw DomainRefused::conflict('confirm Engine remediation before clearing a global incident');
            }

            $locked = Row::of($this->database->selectOne(
                'SELECT status FROM engine_integrity_incidents WHERE id = ? FOR NO KEY UPDATE', [$id],
            ));
            if ($locked->string('status') !== $previous) {
                throw DomainRefused::conflict("the incident must be $previous");
            }
            $evidence = $next === 'resolved' ? ', resolution = ?' : '';
            $this->database->update(
                "UPDATE engine_integrity_incidents SET status = ?, {$next}_at = clock_timestamp(), {$next}_by = ?$evidence WHERE id = ?",
                $next === 'resolved' ? [$next, $operator, $resolution, $id] : [$next, $operator, $id],
            );
            $this->audit->record($event, ActorType::Operator, $id, ['incident_key' => $incident->string('incident_key')], null, $tenant);
        }, writeInstallation: $global);
    }
}
