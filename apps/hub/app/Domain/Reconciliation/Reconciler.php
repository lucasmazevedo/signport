<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Reconciliation;

use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\DeleteEnd;
use App\Domain\Engine\EngineDispatcher;
use App\Domain\Engine\EngineObservations;
use App\Domain\Engine\IntegrityIncidents;
use App\Domain\Installation\OperatingMode;
use App\Domain\LocalAuthorization\ExpireAuthorizations;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\MonotonicDeadline;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\Log;
use RuntimeException;

/**
 * The reconciliation catalogue of plan §15.4, one bounded pass (`signport:reconcile`, run every minute). It only reuses
 * the domain paths: every change is one of their decision transactions, under their locks and compare-and-sets, so
 * concurrent passes and live workers need no coordination, and no decision depends on a pass having run.
 *
 * Order matters: holds and expiry of authorizations first; creates before attempt expiry, so that the dispatcher records
 * an unresolved horizon itself, and before deletes, so that a preparation learned in this pass is cancelled in it;
 * observations last, of what is still live. A consumed authorization is never consumed, signed or resubmitted here, and
 * nothing leaves a hold.
 */
final readonly class Reconciler
{
    /** Items of one step in one pass, the least recently touched first so that a failing item starves nobody. */
    private const int BATCH = 100;

    /** Seconds after which one Engine step starts no further call; each step has its own, so none starves another. */
    private const float ENGINE_BUDGET = 20.0;

    private const int MATERIAL_DAYS = 30;

    public function __construct(
        private Connection $database,
        private OperatingMode $operatingMode,
        private IntegrityIncidents $incidents,
        private ExpireAuthorizations $authorizations,
        private AttemptOutcomes $outcomes,
        private EngineDispatcher $dispatcher,
        private EngineObservations $observations,
    ) {}

    /**
     * @return array<string, int> what the pass did, and what stays for a person (`held`, `open_incidents`, `failed`)
     *
     * @throws DomainRefused without a usable operating mode, or while the installation recovers
     */
    public function run(): array
    {
        $this->requireUsableMode();
        $state = Row::of($this->database->selectOne('SELECT service_state FROM installation'))->string('service_state');
        if ($state !== 'serving') {
            throw DomainRefused::unavailable('the installation is recovering');
        }
        $report = ['held_by_generation' => 0, 'authorizations_expired' => 0, 'attempts_overdue' => 0, 'creates' => 0, 'deletes' => 0,
            'observations' => 0, 'material_removed' => 0, 'deferred' => 0, 'failed' => 0, 'held' => 0, 'open_incidents' => 0];

        $this->guarded($report, 'generation', null, function () use (&$report): void {
            $report['held_by_generation'] += $this->incidents->materialize();
        });
        $this->guarded($report, 'authorization_expiry', null, function () use (&$report): void {
            $report['authorizations_expired'] += $this->authorizations->run();
        });
        $this->creates($report);
        $this->expire($report);
        $this->deletes($report);
        $this->observe($report);
        $this->removeMaterial($report);

        $totals = Row::of($this->database->selectOne(
            "SELECT (SELECT count(*) FROM signing_attempts WHERE status = 'reconciliation_required') AS held, "
            ."(SELECT count(*) FROM engine_integrity_incidents WHERE status <> 'cleared') AS incidents",
        ));
        $report['held'] = $totals->int('held');
        $report['open_incidents'] = $totals->int('incidents');

        return $report;
    }

    /**
     * The operator closes one held attempt as failed.
     *
     * @throws DomainRefused it does not exist or is not waiting for reconciliation
     */
    public function close(string $attemptId): void
    {
        $this->requireUsableMode();
        $found = Row::of($this->database->selectOne('SELECT tenant_id, signing_request_id FROM signing_attempts WHERE id = ?', [$attemptId])
            ?? throw DomainRefused::notFound());
        $tenant = $found->string('tenant_id');
        Locks::decision($this->database, function () use ($tenant, $found, $attemptId): void {
            $this->lockAttempt($tenant, $found->string('signing_request_id'), $attemptId);
            if (! $this->outcomes->closeReconciliation($tenant, $attemptId)) {
                throw DomainRefused::conflict('the attempt is not waiting for reconciliation');
            }
        });
    }

    private function requireUsableMode(): void
    {
        if ($this->operatingMode->modeRefusalReason() !== null) {
            throw DomainRefused::unavailable('a usable operating mode is required');
        }
    }

    /**
     * Interrupted or uncertain creates (§15.3), one send each as for the deletes below: an attempt still being prepared, or a cancelled one whose
     * preparation may exist. The dispatcher decides eligibility and the horizon; the selection leaves out what it would
     * refuse without a dispatch row, which would otherwise stay at the head of the batch and starve the rest.
     * Historical reservations are never selected.
     *
     * @param  array<string, int>  $report
     */
    private function creates(array &$report): void
    {
        $due = $this->database->select(
            'SELECT p.tenant_id, p.attempt_id FROM engine_preparations p '
            .'JOIN signing_attempts a ON a.tenant_id = p.tenant_id AND a.id = p.attempt_id CROSS JOIN installation i '
            ."WHERE p.request_state = 'reserved' AND p.restore_epoch = i.restore_epoch "
            .'AND NOT a.integrity_hold AND a.integrity_generation = i.integrity_generation '
            ."AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = a.tenant_id AND t.status = 'active') "
            ."AND NOT EXISTS (SELECT 1 FROM engine_integrity_incidents x WHERE x.status <> 'cleared' "
            ."AND (x.scope = 'global' OR x.attempt_id = a.id)) "
            ."AND (a.status = 'preparing' OR (a.status = 'cancelled' AND p.cancel_requested_at IS NOT NULL "
            .'AND p.requested_expires_at > clock_timestamp() '
            ."AND EXISTS (SELECT 1 FROM engine_dispatches c WHERE c.attempt_id = p.attempt_id AND c.operation = 'create' "
            ."AND c.outcome IN ('pending', 'unknown', 'created')))) "
            .'ORDER BY (SELECT max(d.claimed_at) FROM engine_dispatches d WHERE d.attempt_id = p.attempt_id) NULLS FIRST, p.attempt_id '
            .'LIMIT '.self::BATCH,
        );
        $this->engine($report, 'create', $due, function (string $tenant, string $attempt) use (&$report): void {
            $end = $this->dispatcher->create($tenant, $attempt, 1);
            $report['creates'] += (int) ($end !== CreateEnd::NotDispatched && $end !== CreateEnd::Superseded);
        });
    }

    /** @param array<string, int> $report */
    private function expire(array &$report): void
    {
        $due = $this->database->select(
            'SELECT a.tenant_id, a.id AS attempt_id, a.signing_request_id FROM signing_attempts a '
            .'LEFT JOIN engine_preparations p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.id '
            ."WHERE a.status IN ('preparing', 'awaiting_consent', 'awaiting_signature', 'signing') "
            ."AND (a.expires_at <= clock_timestamp() OR (a.status IN ('awaiting_consent', 'awaiting_signature') AND p.expires_at <= clock_timestamp())) "
            .'ORDER BY a.expires_at, a.id LIMIT '.self::BATCH,
        );
        foreach ($due as $found) {
            $row = Row::of($found);
            $tenant = $row->string('tenant_id');
            $attempt = $row->string('attempt_id');
            $this->guarded($report, 'expiry', $attempt, function () use (&$report, $row, $tenant, $attempt): void {
                $report['attempts_overdue'] += Locks::decision($this->database, function () use ($row, $tenant, $attempt): int {
                    $this->lockAttempt($tenant, $row->string('signing_request_id'), $attempt);

                    return (int) $this->outcomes->expireDue($tenant, $attempt);
                });
            });
        }
    }

    /**
     * Wanted cancellations of preparations the Engine still holds: cancelled or closed attempts and late results. A
     * refusal or conflict is final, since asking again changes nothing.
     *
     * @param  array<string, int>  $report
     */
    private function deletes(array &$report): void
    {
        $due = $this->database->select(
            'SELECT p.tenant_id, p.attempt_id FROM engine_preparations p '
            ."WHERE p.request_state IN ('bound', 'bound_for_cleanup') AND p.cancel_requested_at IS NOT NULL "
            .'AND p.engine_cancel_confirmed_at IS NULL AND p.expires_at > clock_timestamp() '
            ."AND NOT EXISTS (SELECT 1 FROM engine_dispatches d WHERE d.attempt_id = p.attempt_id AND d.operation = 'delete' "
            ."AND d.outcome IN ('refused', 'conflict')) "
            .'ORDER BY (SELECT max(d.claimed_at) FROM engine_dispatches d WHERE d.attempt_id = p.attempt_id) NULLS FIRST, p.attempt_id '
            .'LIMIT '.self::BATCH,
        );
        $this->engine($report, 'delete', $due, function (string $tenant, string $attempt) use (&$report): void {
            $report['deletes'] += (int) ($this->dispatcher->delete($tenant, $attempt, 1) === DeleteEnd::Deleted);
        });
    }

    /**
     * A fresh observation of every live binding: what detects regression, divergence and absence (§17.3).
     *
     * @param  array<string, int>  $report
     */
    private function observe(array &$report): void
    {
        $due = $this->database->select(
            'SELECT p.tenant_id, p.attempt_id FROM engine_preparations p '
            .'JOIN signing_attempts a ON a.tenant_id = p.tenant_id AND a.id = p.attempt_id CROSS JOIN installation i '
            ."WHERE p.request_state = 'bound' AND p.restore_epoch = i.restore_epoch AND p.expires_at > clock_timestamp() "
            ."AND a.status IN ('awaiting_consent', 'awaiting_signature', 'signing') AND a.expires_at > clock_timestamp() "
            .'ORDER BY (SELECT max(o.response_seq) FROM engine_observations o WHERE o.attempt_id = p.attempt_id) NULLS FIRST, p.attempt_id '
            .'LIMIT '.self::BATCH,
        );
        $this->engine($report, 'observe', $due, function (string $tenant, string $attempt) use (&$report): void {
            $this->observations->read($tenant, $attempt, new MonotonicDeadline(10.0));
            $report['observations']++;
        });
    }

    /**
     * Request material of attempts that ended long ago (§15.3, terminal cleanup). The attempt's deadline stands for its
     * end unless its terminal event is younger; only the database function can remove it, and only from a terminal attempt.
     *
     * @param  array<string, int>  $report
     */
    private function removeMaterial(array &$report): void
    {
        $due = $this->database->select(
            'SELECT p.attempt_id FROM engine_preparations p JOIN signing_attempts a ON a.tenant_id = p.tenant_id AND a.id = p.attempt_id '
            ."WHERE p.request_material_enc IS NOT NULL AND a.status IN ('failed', 'cancelled', 'expired', 'signed') "
            .'AND a.expires_at <= clock_timestamp() - make_interval(days => ?) '
            ."AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.target_type = 'attempt' AND e.target_id = a.id::text "
            ."AND e.event_type IN ('attempt.failed', 'attempt.cancelled', 'attempt.expired', 'signature.published') "
            .'AND e.occurred_at > clock_timestamp() - make_interval(days => ?)) '
            // Nothing that an unresolved incident of the attempt could still need.
            ."AND NOT EXISTS (SELECT 1 FROM engine_integrity_incidents i WHERE i.attempt_id = a.id AND i.status <> 'cleared') ORDER BY a.expires_at LIMIT ".self::BATCH,
            [self::MATERIAL_DAYS, self::MATERIAL_DAYS],
        );
        foreach ($due as $found) {
            $attempt = Row::of($found)->string('attempt_id');
            $this->guarded($report, 'material', $attempt, function () use (&$report, $attempt): void {
                Locks::decision($this->database, fn (): bool => $this->database->statement('SELECT signport_cleanup_request_material(?)', [$attempt]));
                $report['material_removed']++;
            });
        }
    }

    /**
     * @param  array<string, int>  $report
     * @param  array<array-key, mixed>  $due
     * @param  Closure(string, string): void  $work
     */
    private function engine(array &$report, string $step, array $due, Closure $work): void
    {
        $budget = new MonotonicDeadline(self::ENGINE_BUDGET);
        foreach (array_values($due) as $position => $found) {
            if ($budget->expired()) {
                $report['deferred'] += count($due) - $position;

                return;
            }
            $row = Row::of($found);
            $tenant = $row->string('tenant_id');
            $attempt = $row->string('attempt_id');
            $this->guarded($report, $step, $attempt, function () use ($work, $tenant, $attempt): void {
                $work($tenant, $attempt);
            });
        }
    }

    /** L4 tenant, L7 request, L8 attempt, L10 preparation (plan §12.3). */
    private function lockAttempt(string $tenantId, string $requestId, string $attemptId): void
    {
        $this->database->select('SELECT 1 FROM tenants WHERE id = ? FOR SHARE', [$tenantId]);
        $this->database->select('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR SHARE', [$tenantId, $requestId]);
        $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenantId, $attemptId]);
        $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE', [$tenantId, $attemptId]);
    }

    /**
     * One item alone: its failure is counted and logged without its message (SQL and Engine text stay out of logs) and
     * the pass goes on. A state that moved under the pass is not a failure.
     *
     * @param  array<string, int>  $report
     * @param  Closure(): void  $work
     */
    private function guarded(array &$report, string $step, ?string $attemptId, Closure $work): void
    {
        try {
            $work();
        } catch (DomainRefused) {
            // no longer what the selection saw
        } catch (RuntimeException $failure) {
            $report['failed']++;
            Log::warning('reconciliation step failed', ['step' => $step, 'attempt_id' => $attemptId, 'exception' => $failure::class]);
        }
    }
}
