<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceState;
use App\Domain\PublicApi\InstallationSecrets;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Outbox\Outbox;
use App\Infrastructure\Storage\SignedArtifactStorage;
use App\Infrastructure\Storage\StorageProblem;
use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;
use Illuminate\Support\Str;
use PDOException;

/**
 * Durable, resumable finalization of admitted results (MVP-5, D1). One finalization row is the work item. A worker
 * leases it, takes one step at a time and records what it observed before the next one: completion by the Engine, a
 * verified private copy of the artifact, a validation and its report, then publication. No Engine call and no file copy
 * happens inside a database transaction, every write is fenced by the lease token, and the same step can be repeated
 * after any crash because each one is idempotent: the Engine recognises the same operation key and bytes, the copy
 * never replaces a file, and the database refuses a second report round, a second artifact and a second capture.
 *
 * It never produces a signature and never starts another cryptographic operation: a lost answer is answered by
 * repeating the same completion; a contradiction, an integrity failure or an exhausted window holds the attempt for
 * reconciliation, and a held attempt is never published.
 */
final readonly class Finalizer
{
    private const int LEASE_SECONDS = 120;

    /** Rounds of validation that end indeterminate or fail to run before the attempt fails as not confirmed. */
    private const int MAX_VALIDATION_ROUNDS = 3;

    /** Repeats of a step whose outcome is unknown before the attempt is held for reconciliation. */
    private const int MAX_UNKNOWN = 8;

    /** Serialization failure, deadlock, lock timeout, cancelled statement: nothing was decided, the step is repeated. */
    private const array TRANSIENT_SQLSTATES = ['40001', '40P01', '55P03', '57014'];

    public function __construct(
        private Connection $database,
        private InstallationIdentity $identity,
        private OperatingMode $operatingMode,
        private AttemptOutcomes $outcomes,
        private AuditRecorder $audit,
        private InstallationSecrets $secrets,
        private SignedArtifactStorage $storage,
        private FinalizationEngine $engine,
        private Publication $publication,
        private HolderPolicy $holder,
        private Outbox $outbox,
    ) {}

    /** Runs due finalizations, at most `$limit`. @return int how many steps sequences were run */
    public function runDue(int $limit = 10): int
    {
        if ($this->operatingMode->modeRefusalReason() !== null) {
            return 0;
        }
        $ran = 0;
        while ($ran < $limit) {
            try {
                $work = $this->claim();
            } catch (PDOException $failed) {
                if (! $this->transient($failed)) {
                    throw $failed;
                }
                break;
            }
            if ($work === null) {
                break;
            }
            $this->process($work);
            $ran++;
        }

        return $ran;
    }

    /** Runs one named finalization (a test or an operator); false when it is not due, leased or settled. */
    public function runOne(string $attemptId): bool
    {
        $work = $this->claim($attemptId);
        if ($work === null) {
            return false;
        }
        $this->process($work);

        return true;
    }

    private function claim(?string $attemptId = null): ?Work
    {
        $token = (string) Str::uuid7();
        $row = $this->database->selectOne(
            "UPDATE signing_finalizations f SET lease_token = ?, lease_until = clock_timestamp() + make_interval(secs => ?)
             WHERE f.attempt_id = (SELECT attempt_id FROM signing_finalizations WHERE state IN ('admitted', 'completed', 'validating')
                 AND next_run_at <= clock_timestamp() AND (lease_until IS NULL OR lease_until < clock_timestamp())
                 AND (?::uuid IS NULL OR attempt_id = ?::uuid) ORDER BY next_run_at LIMIT 1 FOR UPDATE SKIP LOCKED)
             RETURNING f.tenant_id, f.attempt_id",
            [$token, self::LEASE_SECONDS, $attemptId, $attemptId],
        );

        return $row === null ? null : new Work(Row::of($row)->string('tenant_id'), Row::of($row)->string('attempt_id'), $token);
    }

    private function process(Work $work): void
    {
        try {
            $this->steps($work);
        } catch (PDOException $failed) {
            if (! $this->transient($failed)) {
                throw $failed;
            }
            $this->defer($work);
        }
    }

    private function transient(PDOException $failed): bool
    {
        return in_array((string) $failed->getCode(), self::TRANSIENT_SQLSTATES, true);
    }

    /** Tries the step again shortly; if even that cannot be written, the lease runs out and another claim repeats it. */
    private function defer(Work $work): void
    {
        try {
            $this->later($work, 2);
            $this->release($work);
        } catch (PDOException $failed) {
            if (! $this->transient($failed)) {
                throw $failed;
            }
        }
    }

    private function steps(Work $work): void
    {
        // A sequence of steps under one lease; each step re-reads the row, so a lost lease stops it at the next write.
        for ($step = 0; $step < 6; $step++) {
            $state = $this->state($work);
            if ($state === null || ! in_array($state->string('state'), ['admitted', 'completed', 'validating'], true)) {
                return;
            }
            if ($state->bool('past_deadline') && $state->string('state') !== 'validating') {
                $this->hold($work, 'finalization_deadline');

                return;
            }
            $reason = $this->ineligible($work);
            if ($reason !== null) {
                $this->settleIneligible($work, $reason);

                return;
            }
            try {
                $continue = match ($state->string('state')) {
                    'admitted' => $this->complete($work, $state),
                    'completed' => $this->copyAndAsk($work, $state),
                    default => $this->validate($work, $state),
                };
            } catch (QueryException $refused) {
                // A value the Engine reported broke a database rule (a check or a trigger): the attempt is held, the worker lives.
                if (! in_array($refused->getCode(), ['23001', '23514'], true)) {
                    throw $refused;
                }
                $this->hold($work, 'engine_value_refused');

                return;
            }
            if (! $continue) {
                $this->release($work);

                return;
            }
        }
        $this->release($work);
    }

    /** @return bool whether the next step can follow at once */
    private function complete(Work $work, Row $state): bool
    {
        $found = $this->database->selectOne(
            'SELECT r.signature_enc, p.preparation_id, a.certificate_sha256 FROM signing_results r '
            .'JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.id = r.attempt_id '
            .'JOIN engine_preparations p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.id '
            .'WHERE r.tenant_id = ? AND r.attempt_id = ? AND p.preparation_id IS NOT NULL',
            [$work->tenantId, $work->attemptId],
        );
        $row = $found === null ? null : Row::of($found);
        if ($row === null || $row->nullableString('signature_enc') === null) {
            // The bytes needed to repeat the operation are gone: nothing safe can be done but reconcile.
            $this->hold($work, 'signature_unavailable');

            return false;
        }
        $signature = $this->secrets->open($row->string('signature_enc'));
        $answer = $this->engine->complete($row->string('preparation_id'), $work->attemptId, $signature, $row->string('certificate_sha256'), $state->string('complete_key'));
        unset($signature);

        return match ($answer->kind) {
            CompletionKind::Completed => $this->recordCompletion($work, (string) $answer->artifactRef, (string) $answer->sha256, (int) $answer->size),
            CompletionKind::Refused => $this->failAttempt($work, 'completion_refused', AuditEvent::SignatureCompletionRefused),
            CompletionKind::Contradiction => $this->hold($work, 'completion_contradiction'),
            CompletionKind::Misconfigured => $this->later($work, 60),
            CompletionKind::Later => $this->wait($work, 30),
            CompletionKind::Unknown => $this->unknown($work, $state, 'completion_unknown'),
        };
    }

    private function recordCompletion(Work $work, string $ref, string $sha256, int $size): bool
    {
        return $this->inDecision(function () use ($work, $ref, $sha256, $size): bool {
            $changed = $this->database->update(
                "UPDATE signing_finalizations SET state = 'completed', artifact_ref = ?, artifact_sha256 = ?, artifact_size = ?, completed_at = clock_timestamp(), "
                .'attempts = 0, next_run_at = clock_timestamp() WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND state = ?',
                [$ref, $sha256, $size, $work->tenantId, $work->attemptId, $work->token, 'admitted'],
            );
            if ($changed !== 1) {
                return false;
            }
            // The signature is not needed again once the artifact is recorded: the repeat would read the same artifact.
            $this->database->update(
                'UPDATE signing_results SET signature_enc = NULL, wiped_at = clock_timestamp() WHERE tenant_id = ? AND attempt_id = ? AND signature_enc IS NOT NULL',
                [$work->tenantId, $work->attemptId],
            );
            $this->audit->record(AuditEvent::SignatureCompleted, ActorType::System, $work->attemptId, [], null, $work->tenantId);

            return true;
        });
    }

    /** Copy (outside any transaction), record the copy, then ask for the first validation. */
    private function copyAndAsk(Work $work, Row $state): bool
    {
        $reference = 'signed/'.$work->tenantId.'/'.$work->attemptId.'.pdf';
        $ref = $state->string('artifact_ref');
        $sha = $state->string('artifact_sha256');
        $size = $state->int('artifact_size');
        try {
            $this->storage->copyFromEngine($ref, $reference, $sha, $size);
        } catch (StorageProblem) {
            return $this->unknown($work, $state, 'artifact_unavailable');
        }
        $recorded = $this->inDecision(function () use ($work, $reference, $sha, $size): bool {
            $preparation = $this->database->selectOne('SELECT preparation_id FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ?', [$work->tenantId, $work->attemptId]);
            $this->database->insert(
                'INSERT INTO signed_artifacts (attempt_id, tenant_id, signing_request_id, document_version_id, preparation_id, storage_ref, sha256, size_bytes) '
                .'SELECT a.id, a.tenant_id, a.signing_request_id, a.document_version_id, ?, ?, ?, ? FROM signing_attempts a WHERE a.tenant_id = ? AND a.id = ? '
                .'ON CONFLICT (attempt_id) DO NOTHING',
                [Row::of($preparation)->string('preparation_id'), $reference, $sha, $size, $work->tenantId, $work->attemptId],
            );
            // A repeat after a crash finds its own row; it must be the same bytes.
            $stored = Row::of($this->database->selectOne('SELECT sha256 FROM signed_artifacts WHERE tenant_id = ? AND attempt_id = ?', [$work->tenantId, $work->attemptId]));
            if ($stored->string('sha256') !== $sha) {
                return false;
            }

            return $this->database->update(
                "UPDATE signing_finalizations SET state = 'validating', attempts = 0, next_run_at = clock_timestamp() "
                .'WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND state = ?',
                [$work->tenantId, $work->attemptId, $work->token, 'completed'],
            ) === 1;
        });

        return $recorded ?: $this->hold($work, 'artifact_mismatch');
    }

    /** @return bool whether the next step can follow at once */
    private function validate(Work $work, Row $state): bool
    {
        if ($state->nullableString('validation_id') === null) {
            // Past the window nothing new is asked: what exists is kept for reconciliation.
            return $state->bool('past_deadline') ? $this->hold($work, 'finalization_deadline') : $this->startValidation($work, $state);
        }
        $read = $this->engine->readValidation($state->string('validation_id'), $state->string('artifact_sha256'));

        return match ($read->state) {
            ValidationState::Running => $this->expired($work) ? $this->hold($work, 'finalization_deadline') : $this->later($work, 2),
            ValidationState::Unknown => $this->unknown($work, $state, 'validation_unknown'),
            ValidationState::Later => $this->wait($work, 30),
            ValidationState::Failed => $this->evidence($work, $state, $read) && $this->another($work, $state),
            ValidationState::Completed => $this->decide($work, $state, $read),
        };
    }

    private function startValidation(Work $work, Row $state): bool
    {
        $round = $state->int('validation_round');
        $key = $state->nullableString('validation_key');
        if ($key === null) {
            $round++;
            $key = 'val-'.str_replace('-', '', $work->attemptId).'-'.$round;
            // The key is stored before the call: a crash in between repeats the same key and finds the same validation.
            $stored = $this->inDecision(fn (): bool => $this->database->update(
                'UPDATE signing_finalizations SET validation_round = ?, validation_key = ? WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND validation_key IS NULL',
                [$round, $key, $work->tenantId, $work->attemptId, $work->token],
            ) === 1);
            if (! $stored) {
                return false;
            }
        }
        $bound = Row::of($this->database->selectOne(
            'SELECT a.certificate_sha256, r.policy FROM signing_attempts a JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
            .'WHERE a.tenant_id = ? AND a.id = ?',
            [$work->tenantId, $work->attemptId],
        ));
        $started = $this->engine->startValidation($state->string('artifact_ref'), $state->string('artifact_sha256'), $bound->string('policy'), $bound->string('certificate_sha256'), $key);
        if ($started->refused) {
            return $this->hold($work, 'validation_refused');
        }
        if ($started->later) {
            return $this->wait($work, 30);
        }
        if (! $started->accepted) {
            return $this->unknown($work, $state, 'validation_unknown');
        }
        $this->inDecision(fn (): int => $this->database->update(
            'UPDATE signing_finalizations SET validation_id = ?, attempts = 0, next_run_at = clock_timestamp() + interval \'1 second\' WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND validation_id IS NULL',
            [$started->validationId, $work->tenantId, $work->attemptId, $work->token],
        ));

        return false;
    }

    private function decide(Work $work, Row $state, ValidationRead $read): bool
    {
        if (! $this->evidence($work, $state, $read)) {
            return false;
        }

        return match ($read->decision) {
            'valid' => $this->publish($work, $state),
            'invalid' => $this->failAttempt($work, 'validation_invalid', AuditEvent::SignatureValidated),
            default => $this->another($work, $state),
        };
    }

    /** Records one report round, the evidence kept whatever it said. */
    private function evidence(Work $work, Row $state, ValidationRead $read): bool
    {
        $bound = Row::of($this->database->selectOne(
            'SELECT a.certificate_sha256, r.policy FROM signing_attempts a JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
            .'WHERE a.tenant_id = ? AND a.id = ?',
            [$work->tenantId, $work->attemptId],
        ));

        return $this->inDecision(function () use ($work, $state, $read, $bound): bool {
            $owned = $this->database->selectOne(
                'SELECT 1 FROM signing_finalizations WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? FOR NO KEY UPDATE',
                [$work->tenantId, $work->attemptId, $work->token],
            );
            if ($owned === null) {
                return false;
            }
            $this->database->insert(
                'INSERT INTO validation_reports (tenant_id, attempt_id, round, validation_id, artifact_sha256, expected_policy, expected_certificate_sha256, '
                .'execution_status, decision, signature_valid, certificate_bound, policy_passed, dimensions, reason_codes) '
                .'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?::text[]) ON CONFLICT (tenant_id, attempt_id, round) DO NOTHING',
                [$work->tenantId, $work->attemptId, $state->int('validation_round'), $state->string('validation_id'), $state->string('artifact_sha256'),
                    $bound->string('policy'), $bound->string('certificate_sha256'), $read->state === ValidationState::Completed ? 'completed' : 'failed',
                    $read->decision, $read->signatureValid ? 'true' : 'false', $read->certificateBound ? 'true' : 'false', $read->policyPassed ? 'true' : 'false',
                    json_encode((object) $read->dimensions, JSON_THROW_ON_ERROR), '{'.implode(',', array_map(static fn (string $c): string => '"'.preg_replace('/[^A-Z0-9_]/', '', $c).'"', $read->reasonCodes)).'}'],
            );
            $this->audit->record(AuditEvent::SignatureValidated, ActorType::System, $work->attemptId, ['reason' => $read->decision ?? 'execution_failed'], null, $work->tenantId);

            return true;
        });
    }

    /** An indeterminate or failed run: another round while the window and the rounds last, else not confirmed. */
    private function another(Work $work, Row $state): bool
    {
        if ($this->expired($work)) {
            return $this->hold($work, 'finalization_deadline');
        }
        if ($state->int('validation_round') >= self::MAX_VALIDATION_ROUNDS) {
            return $this->failAttempt($work, 'validation_indeterminate', AuditEvent::SignatureFailed);
        }
        $this->inDecision(fn (): int => $this->database->update(
            'UPDATE signing_finalizations SET validation_key = NULL, validation_id = NULL, attempts = 0, '
            .'next_run_at = clock_timestamp() + make_interval(secs => ?) WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ?',
            [5 * $state->int('validation_round'), $work->tenantId, $work->attemptId, $work->token],
        ));

        return false;
    }

    private function publish(Work $work, Row $state): bool
    {
        // The stored bytes are checked against the record before they become reachable (never trusted from the disk).
        try {
            $this->storage->read('signed/'.$work->tenantId.'/'.$work->attemptId.'.pdf', $state->string('artifact_sha256'), $state->int('artifact_size'));
        } catch (StorageProblem) {
            return $this->hold($work, 'artifact_mismatch');
        }
        // The holder policy decides before anything becomes reachable; without its evidence nothing is published.
        $verdict = $this->holder->evaluate($work->tenantId, $work->attemptId);
        if ($verdict === HolderVerdict::Missing) {
            return $this->hold($work, 'holder_policy_missing');
        }
        if ($verdict === HolderVerdict::Mismatch) {
            return $this->failAttempt($work, 'holder_mismatch', AuditEvent::SignatureFailed);
        }
        try {
            $published = $this->publication->publish($work->tenantId, $work->attemptId, $work->token, $verdict->value);
        } catch (QueryException $refused) {
            // The database refused: a condition changed after the last look. The attempt is held, not published.
            if (in_array($refused->getCode(), ['23001', '23514'], true)) {
                return $this->hold($work, 'publication_refused');
            }
            throw $refused;
        }

        if ($published) {
            return false;
        }
        $reason = $this->ineligible($work);
        if ($reason !== null) {
            return $this->settleIneligible($work, $reason);
        }
        if ($this->expired($work)) {
            // A valid result that came too late: its report and artifact stay, only reconciliation decides.
            return $this->hold($work, 'finalization_deadline');
        }
        // Nothing ended the attempt: the lease ran out mid-step (try again under a fresh claim) or the stored report is not
        // the valid one that was read (an Engine contradiction: held). A valid result is never settled as failed here.
        $alive = $this->database->selectOne('SELECT 1 FROM signing_finalizations WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND lease_until > clock_timestamp()', [$work->tenantId, $work->attemptId, $work->token]);

        return $alive === null ? $this->later($work, 2) : $this->hold($work, 'publication_not_eligible');
    }

    /** The reason this attempt can no longer be finalized, read under its lock; null while it still can. */
    private function ineligible(Work $work): ?string
    {
        $installation = $this->identity->current();
        if ($installation->serviceState !== ServiceState::Serving) {
            return 'recovering';
        }

        return $this->inDecision(function () use ($work, $installation): ?string {
            $this->database->select('SELECT 1 FROM signing_requests r JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id WHERE a.tenant_id = ? AND a.id = ? FOR SHARE OF r', [$work->tenantId, $work->attemptId]);
            $a = $this->database->selectOne(
                'SELECT a.status, a.integrity_hold, a.restore_epoch, a.integrity_generation, r.status AS request_status FROM signing_attempts a '
                .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id WHERE a.tenant_id = ? AND a.id = ? FOR NO KEY UPDATE OF a',
                [$work->tenantId, $work->attemptId],
            );
            $row = Row::of($a);

            return match (true) {
                $row->string('status') === 'reconciliation_required' || ($row->bool('integrity_hold') && $row->string('status') === 'signing') => 'held',
                $row->string('status') !== 'signing' => 'attempt_ended',
                $row->string('request_status') !== 'open' => 'request_not_open',
                $row->int('restore_epoch') !== $installation->restoreEpoch => 'restore_epoch',
                $row->int('integrity_generation') !== $installation->integrityGeneration => 'integrity_generation',
                $this->outcomes->hasUnclearedIncident($work->tenantId, $work->attemptId) => 'incident',
                default => null,
            };
        }) ?? null;
    }

    /** The attempt ended or was held by someone else while the work went on. */
    private function settleIneligible(Work $work, string $reason): bool
    {
        if ($reason === 'recovering') {
            // The installation is restoring: nothing runs, nothing is decided; try again later.
            return $this->later($work, 30);
        }
        if (in_array($reason, ['attempt_ended', 'request_not_open'], true)) {
            $this->inDecision(fn (): int => $this->database->update(
                "UPDATE signing_finalizations SET state = 'failed', failure_code = ?, lease_token = NULL, lease_until = NULL WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ?",
                [$reason, $work->tenantId, $work->attemptId, $work->token],
            ));

            return false;
        }

        return $this->hold($work, $reason);
    }

    /** The attempt becomes `failed`: the finalization ends with it; the artifact, if any, stays private. */
    private function failAttempt(Work $work, string $code, AuditEvent $event): bool
    {
        $this->inDecision(function () use ($work, $code, $event): void {
            $this->database->select('SELECT 1 FROM signing_requests r JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id WHERE a.tenant_id = ? AND a.id = ? FOR SHARE OF r', [$work->tenantId, $work->attemptId]);
            $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$work->tenantId, $work->attemptId]);
            $live = $this->database->selectOne("SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? AND status = 'signing' AND NOT integrity_hold", [$work->tenantId, $work->attemptId]);
            if ($live === null) {
                // Held or ended meanwhile: nothing is failed here; the next look settles it as ineligible.
                return;
            }
            if ($code === 'validation_indeterminate' && $this->expired($work)) {
                // The window closed while waiting for the locks: the next look holds it.
                return;
            }
            $closed = $this->database->update(
                "UPDATE signing_finalizations SET state = 'failed', failure_code = ?, lease_token = NULL, lease_until = NULL WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND state IN ('admitted', 'completed', 'validating')",
                [$code, $work->tenantId, $work->attemptId, $work->token],
            );
            if ($closed !== 1) {
                return;
            }
            $this->database->update(
                "UPDATE signing_attempts SET status = 'failed', failure_code = ?, state_version = state_version + 1 WHERE tenant_id = ? AND id = ? AND status = 'signing' AND NOT integrity_hold",
                [$code, $work->tenantId, $work->attemptId],
            );
            $this->audit->record($event, ActorType::System, $work->attemptId, ['reason' => $code], null, $work->tenantId, 'refused');
            $this->outbox->enqueueHeld('signature.failed', 'signature.failed:'.$work->attemptId, ['attempt_id' => $work->attemptId, 'tenant_id' => $work->tenantId, 'reason' => $code]);
        });

        return false;
    }

    /** Ambiguity that cannot be settled: the attempt keeps its hold and only reconciliation decides. Always false. */
    private function hold(Work $work, string $code): bool
    {
        $this->inDecision(function () use ($work, $code): void {
            $this->database->select('SELECT 1 FROM signing_requests r JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id WHERE a.tenant_id = ? AND a.id = ? FOR SHARE OF r', [$work->tenantId, $work->attemptId]);
            $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$work->tenantId, $work->attemptId]);
            $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', [$work->tenantId, $work->attemptId]);
            $held = $this->database->update(
                "UPDATE signing_finalizations SET state = 'held', failure_code = ?, lease_token = NULL, lease_until = NULL WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND state IN ('admitted', 'completed', 'validating')",
                [$code, $work->tenantId, $work->attemptId, $work->token],
            );
            if ($held !== 1) {
                return;
            }
            $this->outcomes->requireReconciliation($work->tenantId, $work->attemptId, $code);
            $this->audit->record(AuditEvent::SignatureHeld, ActorType::System, $work->attemptId, ['reason' => $code], null, $work->tenantId, 'unknown');
        });

        return false;
    }

    /** The outcome of this step is unknown: repeat later with the same operation; held after too many or past the window. */
    private function unknown(Work $work, Row $state, string $code): bool
    {
        if ($state->int('attempts') + 1 >= self::MAX_UNKNOWN || $state->bool('past_deadline')) {
            return $this->hold($work, $code);
        }
        $this->inDecision(fn (): int => $this->database->update(
            'UPDATE signing_finalizations SET attempts = attempts + 1, next_run_at = clock_timestamp() + make_interval(secs => ?) WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ?',
            [min(300, 2 ** ($state->int('attempts') + 1)), $work->tenantId, $work->attemptId, $work->token],
        ));

        return false;
    }

    private function later(Work $work, int $seconds): bool
    {
        $this->inDecision(fn (): int => $this->database->update(
            'UPDATE signing_finalizations SET next_run_at = clock_timestamp() + make_interval(secs => ?) WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ?',
            [$seconds, $work->tenantId, $work->attemptId, $work->token],
        ));

        return false;
    }

    /** The window as the database sees it now, not as it was when the step began. */
    private function expired(Work $work): bool
    {
        return $this->database->selectOne('SELECT 1 FROM signing_finalizations WHERE tenant_id = ? AND attempt_id = ? AND finalization_deadline <= clock_timestamp()', [$work->tenantId, $work->attemptId]) !== null;
    }

    /** A temporary outage or a rotated credential: repeated without counting, only inside the window. */
    private function wait(Work $work, int $seconds): bool
    {
        return $this->expired($work) ? $this->hold($work, 'finalization_deadline') : $this->later($work, $seconds);
    }

    private function release(Work $work): void
    {
        $this->database->update(
            'UPDATE signing_finalizations SET lease_token = NULL, lease_until = NULL WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ?',
            [$work->tenantId, $work->attemptId, $work->token],
        );
    }

    private function state(Work $work): ?Row
    {
        $row = $this->database->selectOne(
            'SELECT state, complete_key, artifact_ref, artifact_sha256, artifact_size, validation_round, validation_key, validation_id, attempts, '
            .'finalization_deadline <= clock_timestamp() AS past_deadline FROM signing_finalizations WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND lease_until > clock_timestamp()',
            [$work->tenantId, $work->attemptId, $work->token],
        );

        return $row === null ? null : Row::of($row);
    }

    /**
     * @template T
     *
     * @param  \Closure(): T  $step
     * @return T
     */
    private function inDecision(\Closure $step): mixed
    {
        return Locks::decision($this->database, $step);
    }
}
