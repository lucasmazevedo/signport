<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/** Incident persistence under L1 NKU for global incidents and L8 NKU for attempt incidents. */
final readonly class IntegrityIncidents
{
    public function __construct(
        private Connection $database,
        private AuditRecorder $audit,
        private AttemptOutcomes $outcomes,
    ) {}

    /** @param non-empty-list<string> $witnesses
     * @param  array<string, string|bool>  $details
     */
    public function record(
        string $kind,
        string $discriminator,
        ?string $tenantId,
        ?string $attemptId,
        array $witnesses,
        array $details,
    ): void {
        $scope = $attemptId === null ? 'global' : 'attempt';
        $key = hash('sha256', implode('|', ['signport.incident.v1', $kind, $scope, $attemptId ?? 'global', $discriminator]));
        $existing = $this->database->selectOne(
            "SELECT id FROM engine_integrity_incidents WHERE incident_key = ? AND status <> 'cleared' FOR NO KEY UPDATE",
            [$key],
        );
        if ($existing === null) {
            if ($scope === 'global') {
                $this->database->update('UPDATE installation SET integrity_generation = integrity_generation + 1');
            }
            $existing = $this->database->selectOne(
                'INSERT INTO engine_integrity_incidents (incident_key, scope, tenant_id, attempt_id, kind, status, opened_integrity_generation, detected_at) '
                ."SELECT ?, ?, ?, ?, ?, 'open', integrity_generation, clock_timestamp() FROM installation RETURNING id",
                [$key, $scope, $tenantId, $attemptId, $kind],
            );
            $event = AuditEvent::EngineIntegrityIncident;
        } else {
            $event = AuditEvent::EngineIncidentEvidenceAdded;
        }

        $id = Row::of($existing)->string('id');
        foreach ($witnesses as $witness) {
            $this->database->insert(
                'INSERT INTO engine_incident_evidence (incident_id, observation_id, kind, recorded_at, details) VALUES (?, ?, ?, clock_timestamp(), ?::jsonb)',
                [$id, $witness, $kind, json_encode((object) $details, JSON_THROW_ON_ERROR)],
            );
        }
        $this->audit->record($event, ActorType::System, $id, ['kind' => $kind, 'incident_key' => $key], null, $tenantId, incidentTarget: true);
    }

    /** Materialize at most one batch. Eligibility already compares the generations under L1. */
    public function materialize(): int
    {
        $candidates = $this->database->select(
            "SELECT a.tenant_id, a.id FROM signing_attempts a CROSS JOIN installation i
             WHERE a.integrity_generation < i.integrity_generation AND a.status NOT IN ('failed', 'cancelled', 'expired', 'signed')
                AND NOT (a.status = 'reconciliation_required' AND a.integrity_hold)
                AND a.restore_epoch = i.restore_epoch AND i.service_state = 'serving'
             ORDER BY a.id LIMIT 100",
        );
        $changed = 0;
        foreach ($candidates as $candidate) {
            $row = Row::of($candidate);
            $changed += Locks::decision($this->database, function () use ($row): int {
                $tenant = $row->string('tenant_id');
                $attempt = $row->string('id');
                $locked = $this->database->selectOne(
                    'SELECT a.id FROM signing_attempts a CROSS JOIN installation i
                     WHERE a.tenant_id = ? AND a.id = ? AND a.integrity_generation < i.integrity_generation
                        AND a.restore_epoch = i.restore_epoch AND i.service_state = ? FOR NO KEY UPDATE OF a',
                    [$tenant, $attempt, 'serving'],
                );
                if ($locked === null) {
                    return 0;
                }
                $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE', [$tenant, $attempt]);

                return (int) $this->outcomes->requireReconciliation($tenant, $attempt, 'integrity_generation');
            });
        }

        return $changed;
    }

    public function globalGateClosed(): bool
    {
        return $this->database->selectOne(
            "SELECT 1 FROM engine_integrity_incidents WHERE scope = 'global' AND status <> 'cleared' LIMIT 1",
        ) !== null;
    }
}
