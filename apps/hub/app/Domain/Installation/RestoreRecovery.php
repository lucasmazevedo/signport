<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Engine\EngineDispatcher;
use App\Domain\Installation\Keys\KeyAdministration;
use App\Domain\LocalAuthorization\AuthorizationRevocation;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\RestoreAdmission;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Files\Checkpoints;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;

final readonly class RestoreRecovery
{
    public function __construct(
        private Connection $database,
        private RestoreAdmission $admission,
        private InstallationStore $installations,
        private RecoveryJournal $journal,
        private Keyring $keyring,
        private KeyAdministration $keys,
        private AuthorizationRevocation $authorizations,
        private RecoveryMaterial $material,
        private AuditRecorder $audit,
        private Checkpoints $checkpoints,
    ) {}

    /** @return string the recovery identity */
    public function begin(string $source, bool $restoredKeyring, string $verifierFile): string
    {
        if (preg_match('/\A[A-Za-z0-9._-]{1,64}\z/', $source) !== 1) {
            throw new RecoveryRefused('provide a short restore source label');
        }

        return $this->keyring->fence->exclusive(function () use ($source, $restoredKeyring, $verifierFile): string {
            $this->admission->probe();
            $installation = $this->installation();
            $this->journal->requireInstallation($installation->instanceId);
            $epoch = $this->journal->nextEpoch($installation->restoreEpoch);
            $id = (string) Str::uuid();
            $entries = $this->journal->entries();
            $last = end($entries);
            if ($last !== false && $this->journal->openExecution() !== null) {
                $this->append(RecoveryEvent::Abandoned, $last->recoveryId, $last->restoreEpoch, 'declared_new_restore');
            }
            $this->append(RecoveryEvent::Opened, $id, $epoch, $source);
            $this->invocation($id, $epoch, 'begin');
            $this->checkpoints->reached('restore:opened');
            $this->transaction(function () use ($id, $epoch, $restoredKeyring): void {
                $this->database->update("UPDATE installation SET service_state = 'recovering', restore_epoch = ?, recovery_id = ?", [$epoch, $id]);
                $this->mark($id, 1, ['restored_keyring' => $restoredKeyring]);
                $this->record(AuditEvent::RestoreStarted, $id, $epoch);
            });
            $this->checkpoints->reached('restore:committed:1');
            $this->apply($id, $epoch, $verifierFile);

            return $id;
        });
    }

    public function resume(string $id, string $verifierFile): void
    {
        $this->keyring->fence->exclusive(function () use ($id, $verifierFile): void {
            $this->admission->probe();
            $installation = $this->requireExecution($id, ServiceState::Recovering);
            $this->invocation($id, $installation->restoreEpoch, 'resume');
            $this->apply($id, $installation->restoreEpoch, $verifierFile);
        });
    }

    public function finish(string $id): void
    {
        $this->keyring->fence->exclusive(function () use ($id): void {
            $this->admission->probe();
            $current = $this->requireExecution($id);
            $epoch = $current->restoreEpoch;
            $this->invocation($id, $epoch, 'finish');

            $this->transaction(function () use ($id, $epoch): void {
                $installation = $this->requireExecution($id);
                $this->verify($installation, $id);
                if ($installation->serviceState === ServiceState::Serving) {
                    $this->requireStep($id, 7);

                    return;
                }
                if ($this->step($id, 7) !== null) {
                    throw new RecoveryRefused('a finished marker cannot belong to a recovering installation');
                }
                $this->database->update("UPDATE installation SET service_state = 'serving'");
                $this->mark($id, 7);
                $this->record(AuditEvent::RestoreFinished, $id, $epoch);
            });
            $this->checkpoints->reached('restore:committed:7');
            if (! $this->journalHas($id, RecoveryEvent::Finished, 'verified')) {
                $this->append(RecoveryEvent::Finished, $id, $epoch, 'verified');
            }
        });
    }

    /** True when the runtime DSN has verified external admission and the journal is closed. */
    public function reopen(string $id): bool
    {
        return $this->keyring->fence->exclusive(function () use ($id): bool {
            $this->admission->requireOwner(closed: false);
            $installation = $this->installation();
            $this->journal->requireInstallation($installation->instanceId);
            $epoch = $installation->restoreEpoch;
            if ($installation->recoveryId === $id && $installation->serviceState === ServiceState::Serving
                && $this->journalHas($id, RecoveryEvent::Closed, 'admission_reopened')
                && $this->journal->openExecution() === null && $this->step($id, 8) !== null) {
                return $this->material->delivered($this->database, $this->admission) && $this->admission->runtimeReopened($id, $epoch);
            }
            $this->requireExecution($id, ServiceState::Serving);
            if (! $this->journalHas($id, RecoveryEvent::Finished, 'verified')) {
                throw new RecoveryRefused('finish the recovery while admission is closed');
            }

            $this->invocation($id, $epoch, 'reopen');
            if ($this->step($id, 8) === null) {
                $this->admission->probe();
                $this->transaction(function () use ($id, $epoch): void {
                    $installation = $this->requireExecution($id, ServiceState::Serving);
                    $this->verify($installation, $id);
                    $this->database->unprepared('SET LOCAL ROLE NONE');
                    $this->admission->allowRuntime();
                    $this->database->unprepared('SET LOCAL ROLE '.RestoreAdmission::RECOVERY_ROLE);
                    $this->mark($id, 8);
                    $this->record(AuditEvent::RestoreStep, $id, $epoch, 8);
                });
                $this->checkpoints->reached('restore:committed:8');
            }
            if (! $this->material->delivered($this->database, $this->admission) || ! $this->admission->runtimeReopened($id, $epoch)) {
                return false;
            }
            $this->transaction(function () use ($id, $epoch): void {
                $installation = $this->requireExecution($id, ServiceState::Serving);
                $this->requireStep($id, 8);
                $this->verify($installation, $id);
                if ($this->database->selectOne(
                    "SELECT 1 FROM audit_events WHERE event_type = 'hub.restore_recovery_reopened' AND target_id = ?",
                    [$id],
                ) === null) {
                    $this->record(AuditEvent::RestoreReopened, $id, $epoch);
                }
            });
            $this->append(RecoveryEvent::Closed, $id, $epoch, 'admission_reopened');

            return true;
        });
    }

    private function apply(string $id, int $epoch, string $verifierFile): void
    {
        $started = $this->requireStep($id, 1);
        $this->journalStep($id, $epoch, 1);
        foreach ([2, 3, 4, 5] as $step) {
            $this->transaction(function () use ($id, $epoch, $verifierFile, $started, $step): void {
                $installation = $this->requireExecution($id, ServiceState::Recovering);
                if ($this->step($id, $step) !== null) {
                    return;
                }
                $details = match ($step) {
                    2 => ['kid' => $this->keys->recoverUnderFence($installation, $started->bool('restored_keyring'))],
                    3 => $this->revoke(),
                    4 => $this->historicalize($epoch),
                    5 => $this->material->rotate($this->database, $this->admission, $id, $verifierFile),
                };
                $this->mark($id, $step, $details);
                $this->record(AuditEvent::RestoreStep, $id, $epoch, $step);
            });
            $this->checkpoints->reached("restore:committed:$step");
            $this->journalStep($id, $epoch, $step);
        }
    }

    /** @return array{} */
    private function revoke(): array
    {
        $this->authorizations->afterRestore();
        // A backup can hold a verification or reset token that was used after it was taken.
        $this->database->update('UPDATE account_tokens SET used_at = now() WHERE used_at IS NULL');

        return [];
    }

    /** @return array{} */
    private function historicalize(int $epoch): array
    {
        $this->database->update(
            "UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true,
                state_version = state_version + 1
             WHERE restore_epoch < ? AND status IN ('preparing', 'awaiting_consent', 'awaiting_signature', 'signing')",
            [$epoch],
        );
        $this->database->update(
            "UPDATE engine_preparations SET request_state = 'historical'
             WHERE restore_epoch < ? AND request_state IN ('reserved', 'unresolved')",
            [$epoch],
        );
        EngineDispatcher::markStaleDispatchesUnknown($this->database, $epoch);

        return [];
    }

    private function verify(Installation $installation, string $id): void
    {
        foreach ([1, 2, 3, 4, 5] as $step) {
            $this->requireStep($id, $step);
            if (! $this->journalHas($id, RecoveryEvent::StepCompleted, (string) $step)) {
                throw new RecoveryRefused('resume recovery to record every committed step');
            }
        }
        $epoch = $installation->restoreEpoch;
        if ($this->database->selectOne(
            "SELECT 1 FROM local_authorizations WHERE status = 'issued' OR sealed_response IS NOT NULL
             UNION ALL SELECT 1 FROM signing_attempts WHERE
                 restore_epoch >= ? OR (status NOT IN ('failed', 'cancelled', 'expired', 'signed') AND (status <> 'reconciliation_required' OR NOT integrity_hold))
             UNION ALL SELECT 1 FROM engine_preparations WHERE restore_epoch < ? AND request_state IN ('reserved', 'unresolved')
             UNION ALL SELECT 1 FROM engine_dispatches d JOIN engine_preparations p ON p.tenant_id = d.tenant_id AND p.attempt_id = d.attempt_id
                 WHERE d.outcome = 'pending' AND p.restore_epoch < ?
             UNION ALL SELECT 1 FROM account_tokens WHERE used_at IS NULL
                 AND created_at < (SELECT completed_at FROM recovery_steps WHERE recovery_id = ? AND step = 3)
             UNION ALL SELECT 1 FROM sessions UNION ALL SELECT 1 FROM cache
             UNION ALL SELECT 1 FROM cache_locks UNION ALL SELECT 1 FROM idempotency_records LIMIT 1",
            [$epoch, $epoch, $epoch, $id],
        ) !== null) {
            throw new RecoveryRefused('restored signing or session state still needs reconciliation');
        }
        $this->keys->verifyRecoveryUnderFence($installation, $this->requireStep($id, 2)->nullableString('kid'));
        $this->material->verify($this->database, $this->admission, $id, $this->requireStep($id, 5)->string('credential_sha256'));
    }

    private function installation(): Installation
    {
        return $this->installations->find() ?? throw new RecoveryRefused('the restored database has no installation');
    }

    private function requireExecution(string $id, ?ServiceState $state = null): Installation
    {
        $installation = $this->installation();
        $this->journal->requireInstallation($installation->instanceId);
        $entries = $this->journal->entries();
        $last = end($entries);
        if ($last === false || $this->journal->openExecution() !== $id || $installation->recoveryId !== $id
            || $installation->restoreEpoch !== $last->restoreEpoch || ($state !== null && $state !== $installation->serviceState)) {
            throw new RecoveryRefused('the journal and database do not identify the same open execution; declare a new restore if the snapshot changed');
        }

        foreach ($entries as $entry) {
            if ($entry->recoveryId !== $id) {
                continue;
            }
            $step = match ($entry->event) {
                RecoveryEvent::StepCompleted => (int) $entry->detail,
                RecoveryEvent::Finished => 7,
                default => null,
            };
            if ($step !== null && $this->step($id, $step) === null) {
                throw new RecoveryRefused('the database was restored behind its journal; declare a new restore');
            }
        }

        return $installation;
    }

    /** @param Closure(): void $work */
    private function transaction(Closure $work): void
    {
        Locks::exclusive($this->database, function () use ($work): void {
            $this->database->unprepared('SET LOCAL ROLE '.RestoreAdmission::RECOVERY_ROLE);
            $this->installations->lockForChange() ?? throw new RecoveryRefused('the restored database has no installation');
            $work();
        });
    }

    /** @param array<string, string|bool|null> $details */
    private function mark(string $id, int $step, array $details = []): void
    {
        $this->database->insert('INSERT INTO recovery_steps (recovery_id, step, details) VALUES (?, ?, ?::jsonb)',
            [$id, $step, json_encode((object) $details, JSON_THROW_ON_ERROR)]);
    }

    private function step(string $id, int $step): ?Row
    {
        $result = $this->database->selectOne(
            "SELECT (details->>'restored_keyring')::boolean AS restored_keyring, details->>'kid' AS kid,
                details->>'credential_sha256' AS credential_sha256 FROM recovery_steps WHERE recovery_id = ? AND step = ?",
            [$id, $step],
        );

        return $result === null ? null : Row::of($result);
    }

    private function requireStep(string $id, int $step): Row
    {
        return $this->step($id, $step) ?? throw new RecoveryRefused("recovery step $step has not committed");
    }

    private function journalStep(string $id, int $epoch, int $step): void
    {
        if (! $this->journalHas($id, RecoveryEvent::StepCompleted, (string) $step)) {
            $this->append(RecoveryEvent::StepCompleted, $id, $epoch, (string) $step);
        }
    }

    private function journalHas(string $id, RecoveryEvent $event, string $detail): bool
    {
        foreach ($this->journal->entries() as $entry) {
            if ($entry->event === $event && $entry->recoveryId === $id && $entry->detail === $detail) {
                return true;
            }
        }

        return false;
    }

    private function invocation(string $id, int $epoch, string $phase): void
    {
        $this->append(RecoveryEvent::Invocation, $id, $epoch, $phase.':'.getmypid());
    }

    private function append(RecoveryEvent $event, string $id, int $epoch, string $detail): void
    {
        $this->journal->append(new RecoveryEntry($event, $id, $epoch, $detail));
    }

    private function record(AuditEvent $event, string $id, int $epoch, ?int $step = null): void
    {
        $details = ['recovery_id' => $id, 'restore_epoch' => $epoch];
        if ($step !== null) {
            $details['phase'] = $step;
        }
        $this->audit->record($event, ActorType::Operator, $id, $details);
    }
}
