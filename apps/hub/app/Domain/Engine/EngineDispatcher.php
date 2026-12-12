<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\OperatingMode;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\Dto\CancelPreparationResponse;
use App\Infrastructure\Engine\Dto\Preparation;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineReply;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Engine\ReplyKind;
use App\Infrastructure\Engine\TransportFailure;
use App\Infrastructure\Files\Checkpoints;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use RuntimeException;

/**
 * The durable dispatch protocol for state-changing Engine calls (plan §15.3, R3-05, R4-05). Every create or delete is
 * an individually identified `engine_dispatches` row:
 *
 *   1. claim transaction: verify, reclassify an expired `pending` row as `unknown`, insert the new row `pending`, COMMIT;
 *   2. recheck in a short transaction, then send exactly once (the client never re-sends);
 *   3. classification transaction: the row leaves `pending` for its outcome and the outcome's effects are applied.
 *
 * Properties, kept distinct: a database property (one `pending` row per operation, by a partial unique index); NOT network
 * mutual exclusion (a paused worker may still send after its row was reclassified); and the one that safety rests on:
 * one stable idempotency key per attempt, uncertainty that is never erased, and the binding compare-and-set.
 *
 * Time. Validity decisions use the PostgreSQL clock, sampled once after the locks. The operation-wide deadline that bounds
 * the whole run (every wait and every HTTP call) is monotonic and created once from the horizon the first claim read, so a
 * wall-clock change cannot lengthen it.
 */
final readonly class EngineDispatcher
{
    /** Sends of one delete run. */
    private const int DELETE_SENDS = 4;

    /** @var (Closure(float): void) */
    private Closure $sleep;

    /**
     * @param  (Closure(float): void)|null  $sleep  seconds; tests inject a recorder
     * @param  (Closure(): int)|null  $nanoseconds  a monotonic source for the operation deadline; tests inject a fake
     */
    public function __construct(
        private Connection $database,
        private EngineClient $client,
        private EngineTiming $timing,
        private RequestMaterial $material,
        private AttemptOutcomes $outcomes,
        private PreparationBinding $binding,
        private AuditRecorder $audit,
        private OperatingMode $operatingMode,
        private Checkpoints $checkpoints,
        private EngineObservations $observations,
        ?Closure $sleep = null,
        private ?Closure $nanoseconds = null,
    ) {
        $this->sleep = $sleep ?? static function (float $seconds): void {
            usleep((int) ($seconds * 1_000_000));
        };
    }

    /** Recovery holds L0 exclusively with admission closed. Keep every dispatch, including uncertainty. */
    public static function markStaleDispatchesUnknown(Connection $database, int $epoch): void
    {
        $database->update(
            "UPDATE engine_dispatches d SET outcome = 'unknown', classified_at = clock_timestamp()
             FROM engine_preparations p WHERE d.tenant_id = p.tenant_id AND d.attempt_id = p.attempt_id
                AND p.restore_epoch < ? AND d.outcome = 'pending'",
            [$epoch],
        );
    }

    // ------------------------------------------------------------------ create

    /**
     * Dispatches creates for one attempt until the outcome is decided, the horizon is reached or the run must stop.
     * A reconciler pass bounds the sends: what stays unresolved keeps its reservation and its uncertainty for a later run.
     */
    public function create(string $tenantId, string $attemptId, int $maxSends = PHP_INT_MAX): CreateEnd
    {
        $this->assertNoTransaction();
        $deadline = null;
        $sent = 0;
        while (true) {
            $claim = $this->claimCreate($tenantId, $attemptId);
            if ($claim instanceof CreateEnd) {
                return $claim;
            }
            $deadline ??= new MonotonicDeadline($claim->secondsLeft, $this->nanoseconds);
            $this->checkpoints->reached('engine.after_claim');
            // The recheck always runs: it closes the just-made claim as unknown when the deadline is already spent.
            if (! $this->recheck($tenantId, $attemptId, $claim, 'create', $deadline)) {
                return $deadline->expired() ? $this->horizon($tenantId, $attemptId) : CreateEnd::Superseded;
            }
            $this->checkpoints->reached('engine.before_send');
            $requestSequence = $this->observations->sequence();
            $reply = null;
            $local = false;
            try {
                $reply = $this->client->createPreparation($claim->request ?? throw new RuntimeException('no request'), $claim->idempotencyKey ?? '', $deadline, $claim->correlationId);
            } catch (TransportFailure) {
                // The send may or may not have happened: classified as unknown below.
            } catch (InvalidArgumentException) {
                $local = true; // refused by the client's own contract check, before any send
            }
            $responseSequence = $this->observations->sequence();
            $this->checkpoints->reached('engine.after_send');
            $verdict = $this->classifyCreate($tenantId, $attemptId, $claim, $reply, $local, $requestSequence, $responseSequence);
            $this->checkpoints->reached('engine.after_classify');
            if ($verdict->preparation !== null) {
                return $this->binding->bind($tenantId, $attemptId, $verdict->preparation, $claim->stateVersion, $requestSequence, $responseSequence);
            }
            if ($verdict->end !== null) {
                return $verdict->end;
            }
            $sent++;
            $wait = max(EngineTiming::backoff($sent), $verdict->retryAfter ?? 0.0);
            if ($wait >= $deadline->remaining()) {
                // Neither a backoff nor a Retry-After may carry the run to or past the horizon: stop without sleeping.
                return $this->horizon($tenantId, $attemptId);
            }
            if ($sent >= $maxSends) {
                return CreateEnd::Unresolved;
            }
            ($this->sleep)($wait);
        }
    }

    /** The claim must commit before the send and no lock may be held across the network call (plan §15.3). */
    private function assertNoTransaction(): void
    {
        if ($this->database->transactionLevel() !== 0) {
            throw new LogicException('the Engine dispatcher must not run inside a transaction');
        }
    }

    private function claimCreate(string $tenantId, string $attemptId): DispatchClaim|CreateEnd
    {
        if ($this->operatingMode->refusalReason(AuthorizationAction::StartAttempt) !== null) {
            return CreateEnd::NotDispatched;
        }

        return Locks::decision($this->database, function () use ($tenantId, $attemptId): DispatchClaim|CreateEnd {
            [$attempt, $prep, $installation, $tenant] = $this->read($tenantId, $attemptId);
            $t = $this->instant();
            $this->reclassifyExpired($tenantId, $attemptId, 'create', $t);
            $window = $this->window($attemptId, $t, $this->timing->tau());
            if ($prep->string('request_state') === 'reserved' && (! $window->bool('before_horizon') || ! $window->bool('retained'))) {
                return $this->finalizeHorizon($attempt, $prep);
            }
            if ($this->createRefusal($attempt, $prep, $installation, $tenant) !== null) {
                return CreateEnd::NotDispatched;
            }
            if ($this->pending($attemptId, 'create')) {
                return CreateEnd::NotDispatched; // another worker's claim is live: one waits, never two pending
            }
            try {
                $request = $this->material->request(
                    $this->sealedMaterial($attemptId),
                    $this->requestFields($prep),
                    $prep->string('request_body_sha256'),
                );
            } catch (RuntimeException) {
                $this->outcomes->openIncident($tenantId, $attemptId, 'request_material_unusable');
                $this->outcomes->requireReconciliation($tenantId, $attemptId, 'request_material_unusable');

                return CreateEnd::Incident;
            }
            $dispatchId = $this->insertDispatch($tenantId, $attemptId, 'create', $t, $this->timing->tau());

            return new DispatchClaim($dispatchId['id'], $dispatchId['seq'], $attempt->int('state_version'), (string) Str::uuid(),
                $window->float('secs'), $request, $prep->string('engine_idempotency_key'));
        });
    }

    private function createRefusal(Row $attempt, Row $prep, Row $installation, Row $tenant, ?string $ownClaim = null): ?string
    {
        $epoch = $installation->int('restore_epoch');
        if ($prep->string('request_state') !== 'reserved') {
            return 'the reservation is not reserved';
        }
        if ($installation->string('service_state') !== 'serving' || $attempt->int('restore_epoch') !== $epoch || $prep->int('restore_epoch') !== $epoch) {
            return 'the installation or its epoch does not allow it';
        }
        $status = $attempt->string('status');
        if ($status === 'cancelled') {
            // Only to learn the id of a creation that may already exist, so that it can be deleted (plan §15.3, cancellation
            // during creation): a first create is never sent for a cancelled attempt, and no hold, incident, generation or
            // tenant state is waived.
            if ($prep->nullableString('cancel_requested_at') === null) {
                return 'the attempt is cancelled without a cleanup request';
            }
            if ($attempt->bool('integrity_hold') || $tenant->string('status') !== 'active'
                || $attempt->int('integrity_generation') !== $installation->int('integrity_generation')
                || $this->outcomes->hasUnclearedIncident($attempt->string('tenant_id'), $attempt->string('id'))) {
                return 'the attempt is not eligible';
            }

            return $this->database->selectOne(
                "SELECT 1 FROM engine_dispatches WHERE attempt_id = ? AND operation = 'create' AND outcome IN ('pending', 'unknown', 'created') AND id::text <> coalesce(?, '') LIMIT 1",
                [$attempt->string('id'), $ownClaim],
            ) !== null ? null : 'no creation can be in progress';
        }
        if ($status !== 'preparing' || $attempt->bool('integrity_hold') || $tenant->string('status') !== 'active'
            || $attempt->int('integrity_generation') !== $installation->int('integrity_generation')
            || $this->outcomes->hasUnclearedIncident($attempt->string('tenant_id'), $attempt->string('id'))) {
            return 'the attempt is not eligible';
        }

        return null;
    }

    /**
     * Immediately before the network write (R4-05): the claim is still `pending`, the attempt is still eligible, the dispatch rule
     * still holds and the monotonic deadline is not spent. A failure means no send; the claim, if still pending, becomes `unknown`.
     */
    private function recheck(string $tenantId, string $attemptId, DispatchClaim $claim, string $operation, MonotonicDeadline $deadline): bool
    {
        $mode = $operation === 'create' ? $this->operatingMode->refusalReason(AuthorizationAction::StartAttempt) : $this->operatingMode->modeRefusalReason();
        if ($mode !== null) {
            return $this->abandon($tenantId, $attemptId, $claim);
        }
        $ok = Locks::decision($this->database, function () use ($tenantId, $attemptId, $claim, $operation, $deadline): bool {
            [$attempt, $prep, $installation, $tenant] = $this->read($tenantId, $attemptId);
            $dispatch = $this->database->selectOne(
                'SELECT outcome FROM engine_dispatches WHERE id = ? AND tenant_id = ? AND attempt_id = ?',
                [$claim->dispatchId, $tenantId, $attemptId],
            );
            if ($dispatch === null || Row::of($dispatch)->string('outcome') !== 'pending') {
                return false; // reclassified by another worker: this send must not happen
            }
            $t = $this->instant();
            if ($operation === 'create') {
                $window = $this->window($attemptId, $t, $this->timing->tau());
                $allowed = $window->bool('before_horizon') && $window->bool('retained') && $this->createRefusal($attempt, $prep, $installation, $tenant, $claim->dispatchId) === null;
            } else {
                $allowed = $installation->string('service_state') === 'serving' && $this->deleteRefusal($prep, $t) === null;
            }
            if (! $allowed || $deadline->expired()) {
                $this->classify($claim->dispatchId, 'unknown', null, null, $tenantId, $attemptId);

                return false;
            }

            return true;
        });

        return $ok;
    }

    /** The operating mode forbids the send: the claim is closed as unknown, since it cannot be proved unsent. */
    private function abandon(string $tenantId, string $attemptId, DispatchClaim $claim): bool
    {
        Locks::decision($this->database, function () use ($tenantId, $attemptId, $claim): void {
            $this->read($tenantId, $attemptId);
            $this->classify($claim->dispatchId, 'unknown', null, null, $tenantId, $attemptId);
        });

        return false;
    }

    private function classifyCreate(string $tenantId, string $attemptId, DispatchClaim $claim, ?EngineReply $reply, bool $local, int $requestSequence, int $responseSequence): DispatchVerdict
    {
        return Locks::decision($this->database, function () use ($tenantId, $attemptId, $claim, $reply, $local, $requestSequence, $responseSequence): DispatchVerdict {
            [$attempt, $prep, $installation] = $this->read($tenantId, $attemptId);
            $canObserve = $prep->int('restore_epoch') === $installation->int('restore_epoch')
                && $installation->string('service_state') === 'serving' && $requestSequence < $responseSequence;
            $other = $this->database->selectOne(
                "SELECT 1 FROM engine_dispatches WHERE attempt_id = ? AND operation = 'create' AND id <> ? AND outcome IN ('pending', 'unknown') LIMIT 1",
                [$attemptId, $claim->dispatchId],
            ) !== null;
            $status = $reply?->status;
            $code = $reply?->error?->code;

            if ($local) {
                // The request never left the Hub: a definitive refusal of this dispatch, never a send.
                return $this->refuse($tenantId, $attemptId, $claim, null, 'REQUEST_INVALID', $attempt, $other);
            }
            if ($reply !== null && $reply->kind === ReplyKind::Success && $reply->value instanceof Preparation) {
                if (! $this->binding->echoes($reply->value, $prep, $attempt)) {
                    $this->classify($claim->dispatchId, 'unknown', $status, null, $tenantId, $attemptId);
                    $this->outcomes->requireReconciliation($tenantId, $attemptId, 'binding_mismatch');
                    if ($canObserve) {
                        $this->observations->recordDivergentCreate($prep, $attempt, $requestSequence, $responseSequence, $reply->value);
                    }
                    $this->outcomes->openIncident($tenantId, $attemptId, 'binding_mismatch');

                    return DispatchVerdict::stop(CreateEnd::Incident);
                }
                $this->classify($claim->dispatchId, 'created', $status, null, $tenantId, $attemptId);

                return DispatchVerdict::bind($reply->value);
            }
            if ($canObserve) {
                $outcome = $reply === null || in_array($reply->status, [429, 503], true) ? 'unavailable' : 'invalid';
                $this->observations->record($prep, $requestSequence, $responseSequence, $outcome, null);
            }
            if ($reply === null || $reply->kind === ReplyKind::Undeclared || $reply->kind === ReplyKind::NotReady
                || ($reply->kind === ReplyKind::Invalid && ($status === null || $status < 400))) {
                // Transport failure, an undeclared status (including a 200) or a 2xx with an invalid body: uncertain.
                $this->classify($claim->dispatchId, 'unknown', $status, null, $tenantId, $attemptId);
                if ($reply !== null && $reply->kind === ReplyKind::Invalid && $status === 201) {
                    $this->outcomes->openIncident($tenantId, $attemptId, 'invalid_engine_response');
                    $this->outcomes->requireReconciliation($tenantId, $attemptId, 'invalid_engine_response');

                    return DispatchVerdict::stop(CreateEnd::Incident);
                }

                return DispatchVerdict::retry($reply?->retryAfterSeconds);
            }
            if ($reply->kind === ReplyKind::Invalid || $status === null) {
                $this->classify($claim->dispatchId, 'unknown', $status, null, $tenantId, $attemptId);

                return DispatchVerdict::retry($reply->retryAfterSeconds);
            }
            // A declared error with a valid body that echoes the correlation id.
            if ($status === 429) {
                $this->classify($claim->dispatchId, 'retry_later', 429, $code, $tenantId, $attemptId);

                return DispatchVerdict::retry($reply->retryAfterSeconds);
            }
            if ($status === 409) {
                $this->classify($claim->dispatchId, 'conflict', 409, $code, $tenantId, $attemptId);
                $this->outcomes->openIncident($tenantId, $attemptId, 'idempotency_conflict');
                $this->outcomes->requireReconciliation($tenantId, $attemptId, 'idempotency_conflict');

                return DispatchVerdict::stop(CreateEnd::ReconciliationRequired);
            }
            if ($status >= 500) {
                $this->classify($claim->dispatchId, 'unknown', $status, $code, $tenantId, $attemptId);

                return DispatchVerdict::retry($reply->retryAfterSeconds);
            }

            return $this->refuse($tenantId, $attemptId, $claim, $status, $code, $attempt, $other);
        }, writeInstallation: true);
    }

    /** A definitive refusal. After an earlier uncertain request it does not prove that nothing was produced (plan §15.3). */
    private function refuse(string $tenantId, string $attemptId, DispatchClaim $claim, ?int $status, ?string $code, Row $attempt, bool $other): DispatchVerdict
    {
        $this->classify($claim->dispatchId, 'refused', $status, $code, $tenantId, $attemptId);
        if ($attempt->string('status') !== 'preparing') {
            return DispatchVerdict::stop(CreateEnd::Refused);
        }
        if ($other) {
            $this->outcomes->requireReconciliation($tenantId, $attemptId, 'engine_refused_after_uncertainty');

            return DispatchVerdict::stop(CreateEnd::ReconciliationRequired);
        }
        $this->outcomes->fail($tenantId, $attemptId, $attempt->int('state_version'), 'engine_refused');

        return DispatchVerdict::stop(CreateEnd::Refused);
    }

    /** The horizon was reached (or can no longer be met) while unresolved. */
    private function horizon(string $tenantId, string $attemptId): CreateEnd
    {
        return Locks::decision($this->database, function () use ($tenantId, $attemptId): CreateEnd {
            [$attempt, $prep] = $this->read($tenantId, $attemptId);

            return $this->finalizeHorizon($attempt, $prep);
        });
    }

    private function finalizeHorizon(Row $attempt, Row $prep): CreateEnd
    {
        if ($prep->string('request_state') !== 'reserved') {
            return CreateEnd::NotDispatched;
        }
        $this->database->update("UPDATE engine_preparations SET request_state = 'unresolved' WHERE tenant_id = ? AND attempt_id = ? AND request_state = 'reserved'",
            [$prep->string('tenant_id'), $prep->string('attempt_id')]);
        if ($attempt->string('status') === 'preparing') {
            $this->outcomes->expire($attempt->string('tenant_id'), $attempt->string('id'), $attempt->int('state_version'), 'engine_outcome_unknown');
        }

        return CreateEnd::Expired;
    }

    // ------------------------------------------------------------------ delete

    /** Dispatches DELETE for a preparation that must not stay (cancelled attempt, late or historical result). */
    public function delete(string $tenantId, string $attemptId, int $maxSends = self::DELETE_SENDS): DeleteEnd
    {
        $this->assertNoTransaction();
        $deadline = null;
        for ($sent = 1; $sent <= $maxSends; $sent++) {
            $claim = $this->claimDelete($tenantId, $attemptId);
            if ($claim instanceof DeleteEnd) {
                return $claim;
            }
            $deadline ??= new MonotonicDeadline($claim->secondsLeft, $this->nanoseconds);
            $this->checkpoints->reached('engine.delete_after_claim');
            if (! $this->recheck($tenantId, $attemptId, $claim, 'delete', $deadline)) {
                return DeleteEnd::Superseded;
            }
            $requestSequence = $this->observations->sequence();
            $reply = null;
            try {
                $reply = $this->client->cancelPreparation($claim->preparationId ?? '', $deadline, $claim->correlationId);
            } catch (TransportFailure|InvalidArgumentException) {
                // uncertain, classified as unknown below
            }
            $responseSequence = $this->observations->sequence();
            $this->checkpoints->reached('engine.delete_after_send');
            $verdict = $this->classifyDelete($tenantId, $attemptId, $claim, $reply, $requestSequence, $responseSequence);
            if ($verdict->deleteEnd !== null) {
                return $verdict->deleteEnd;
            }
            $wait = max(EngineTiming::backoff($sent), $verdict->retryAfter ?? 0.0);
            if ($sent === $maxSends || $wait >= $deadline->remaining()) {
                return DeleteEnd::Stopped;
            }
            ($this->sleep)($wait);
        }

        return DeleteEnd::Stopped;
    }

    private function claimDelete(string $tenantId, string $attemptId): DispatchClaim|DeleteEnd
    {
        if ($this->operatingMode->modeRefusalReason() !== null) {
            return DeleteEnd::NotDispatched;
        }

        return Locks::decision($this->database, function () use ($tenantId, $attemptId): DispatchClaim|DeleteEnd {
            [, $prep, $installation] = $this->read($tenantId, $attemptId);
            if ($installation->string('service_state') !== 'serving') {
                return DeleteEnd::NotDispatched;
            }
            $t = $this->instant();
            $this->reclassifyExpired($tenantId, $attemptId, 'delete', $t);
            $refusal = $this->deleteRefusal($prep, $t);
            if ($refusal !== null) {
                return $refusal === 'nothing to delete' ? DeleteEnd::NotNeeded : DeleteEnd::NotDispatched;
            }
            if ($this->pending($attemptId, 'delete')) {
                return DeleteEnd::NotDispatched;
            }
            $row = $this->insertDispatch($tenantId, $attemptId, 'delete', $t, EngineTiming::DELETE_TAU);
            $left = Row::of($this->database->selectOne(
                'SELECT extract(epoch FROM (expires_at - ?::timestamptz))::float8 AS secs FROM engine_preparations WHERE attempt_id = ?',
                [$t, $attemptId],
            ))->float('secs');

            return new DispatchClaim($row['id'], $row['seq'], 0, (string) Str::uuid(), min($left, 120.0), preparationId: $prep->string('preparation_id'));
        });
    }

    private function deleteRefusal(Row $prep, string $t): ?string
    {
        if (! in_array($prep->string('request_state'), ['bound', 'bound_for_cleanup'], true) || $prep->nullableString('cancel_requested_at') === null
            || $prep->nullableString('engine_cancel_confirmed_at') !== null) {
            return $prep->nullableString('engine_cancel_confirmed_at') !== null ? 'nothing to delete' : 'no cleanup is wanted';
        }
        $alive = Row::of($this->database->selectOne(
            'SELECT (?::timestamptz < expires_at) AS alive FROM engine_preparations WHERE attempt_id = ?',
            [$t, $prep->string('attempt_id')],
        ))->bool('alive');

        // Past its own expiry the Engine has expired it: a DELETE would only meet 409.
        return $alive ? null : 'nothing to delete';
    }

    private function classifyDelete(string $tenantId, string $attemptId, DispatchClaim $claim, ?EngineReply $reply, int $requestSequence, int $responseSequence): DispatchVerdict
    {
        return Locks::decision($this->database, function () use ($tenantId, $attemptId, $claim, $reply, $requestSequence, $responseSequence): DispatchVerdict {
            [, $prep, $installation] = $this->read($tenantId, $attemptId);
            if ($prep->string('request_state') === 'bound' && $prep->int('restore_epoch') === $installation->int('restore_epoch')
                && $installation->string('service_state') === 'serving' && $requestSequence < $responseSequence) {
                [$outcome, $observed] = match (true) {
                    $reply?->value instanceof CancelPreparationResponse && $reply->value->preparationId === $prep->string('preparation_id') => ['observed', 'cancelled'],
                    $reply?->kind === ReplyKind::Rejected && $reply->status === 404 && $reply->error?->code === 'NOT_FOUND' => ['not_found', null],
                    $reply === null || in_array($reply->status, [429, 503], true) => ['unavailable', null],
                    default => ['invalid', null],
                };
                $this->observations->record($prep, $requestSequence, $responseSequence, $outcome, $observed);
            }
            $status = $reply?->status;
            $code = $reply?->error?->code;
            if ($reply !== null && $reply->kind === ReplyKind::Success && $reply->value instanceof CancelPreparationResponse) {
                if (! hash_equals($prep->string('preparation_id'), $reply->value->preparationId)) {
                    $this->classify($claim->dispatchId, 'unknown', $status, null, $tenantId, $attemptId);
                    $this->outcomes->openIncident($tenantId, $attemptId, 'delete_binding_mismatch');

                    return DispatchVerdict::stopDelete(DeleteEnd::Conflict);
                }
                $this->classify($claim->dispatchId, 'deleted', $status, null, $tenantId, $attemptId);
                $this->database->update('UPDATE engine_preparations SET engine_cancel_confirmed_at = clock_timestamp() '
                    .'WHERE tenant_id = ? AND attempt_id = ? AND engine_cancel_confirmed_at IS NULL', [$tenantId, $attemptId]);

                return DispatchVerdict::stopDelete(DeleteEnd::Deleted);
            }
            if ($reply === null || $reply->kind !== ReplyKind::Rejected || $status === null) {
                $this->classify($claim->dispatchId, 'unknown', $status, null, $tenantId, $attemptId);

                return DispatchVerdict::retry($reply?->retryAfterSeconds);
            }
            if ($status === 429) {
                $this->classify($claim->dispatchId, 'retry_later', 429, $code, $tenantId, $attemptId);

                return DispatchVerdict::retry($reply->retryAfterSeconds);
            }
            if ($status >= 500) {
                $this->classify($claim->dispatchId, 'unknown', $status, $code, $tenantId, $attemptId);

                return DispatchVerdict::retry($reply->retryAfterSeconds);
            }
            if ($status === 409) {
                $this->classify($claim->dispatchId, 'conflict', 409, $code, $tenantId, $attemptId);
                $this->outcomes->openIncident($tenantId, $attemptId, 'delete_conflict');

                return DispatchVerdict::stopDelete(DeleteEnd::Conflict);
            }
            $this->classify($claim->dispatchId, 'refused', $status, $code, $tenantId, $attemptId);

            return DispatchVerdict::stopDelete(DeleteEnd::Refused);
        }, writeInstallation: true);
    }

    // ------------------------------------------------------------------ shared

    /**
     * L4 tenant, L7 request, L8 attempt, L10 preparation (plan §12.3), then the installation row that the decision already
     * holds with FOR SHARE (L1).
     *
     * @return array{0: Row, 1: Row, 2: Row, 3: Row} attempt, preparation, installation, tenant
     */
    private function read(string $tenantId, string $attemptId): array
    {
        $tenant = Row::of($this->database->selectOne('SELECT status FROM tenants WHERE id = ? FOR SHARE', [$tenantId]));
        $request = Row::of($this->database->selectOne('SELECT signing_request_id FROM signing_attempts WHERE tenant_id = ? AND id = ?', [$tenantId, $attemptId]));
        $this->database->select('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR SHARE', [$tenantId, $request->string('signing_request_id')]);
        $attempt = Row::of($this->database->selectOne('SELECT * FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenantId, $attemptId]));
        $prep = Row::of($this->database->selectOne('SELECT * FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE', [$tenantId, $attemptId]));
        $installation = Row::of($this->database->selectOne('SELECT service_state, restore_epoch, integrity_generation FROM installation'));

        return [$attempt, $prep, $installation, $tenant];
    }

    /** The one sampled decision instant of a transaction (plan §9.3), as text that casts back exactly. */
    private function instant(): string
    {
        return Row::of($this->database->selectOne('SELECT clock_timestamp()::text AS t'))->string('t');
    }

    private function window(string $attemptId, string $t, int $tau): Row
    {
        return Row::of($this->database->selectOne(
            'SELECT (?::timestamptz < requested_expires_at - make_interval(secs => ?)) AS before_horizon, '
            .'(?::timestamptz + make_interval(secs => ?) < first_requested_at + make_interval(secs => ?)) AS retained, '
            .'extract(epoch FROM (requested_expires_at - make_interval(secs => ?) - ?::timestamptz))::float8 AS secs '
            .'FROM engine_preparations WHERE attempt_id = ?',
            [$t, EngineTiming::HORIZON_MARGIN, $t, $tau, $this->timing->retentionLimit(), EngineTiming::HORIZON_MARGIN, $t, $attemptId],
        ));
    }

    /** A claim whose deadline has passed is closed as `unknown`; it stays so for good (plan §15.3). */
    private function reclassifyExpired(string $tenantId, string $attemptId, string $operation, string $t): void
    {
        $rows = $this->database->select(
            "UPDATE engine_dispatches SET outcome = 'unknown', classified_at = ?::timestamptz "
            ."WHERE attempt_id = ? AND operation = ? AND outcome = 'pending' AND deadline_at <= ?::timestamptz RETURNING id",
            [$t, $attemptId, $operation, $t],
        );
        for ($i = 0; $i < count($rows); $i++) {
            $this->audit->record(AuditEvent::EngineDispatchUnknown, ActorType::System, $attemptId, ['reason' => 'deadline_passed'], null, $tenantId, 'unknown');
        }
    }

    private function pending(string $attemptId, string $operation): bool
    {
        return $this->database->selectOne("SELECT 1 FROM engine_dispatches WHERE attempt_id = ? AND operation = ? AND outcome = 'pending' LIMIT 1", [$attemptId, $operation]) !== null;
    }

    /** @return array{id: string, seq: int} */
    private function insertDispatch(string $tenantId, string $attemptId, string $operation, string $t, int $tau): array
    {
        $seq = Row::of($this->database->selectOne('SELECT coalesce(max(seq), 0) + 1 AS n FROM engine_dispatches WHERE attempt_id = ?', [$attemptId]))->int('n');
        $id = (string) Str::uuid7();
        $this->database->insert(
            'INSERT INTO engine_dispatches (id, tenant_id, attempt_id, seq, operation, claimed_at, deadline_at, outcome) '
            ."VALUES (?, ?, ?, ?, ?, ?::timestamptz, ?::timestamptz + make_interval(secs => ?), 'pending')",
            [$id, $tenantId, $attemptId, $seq, $operation, $t, $t, $tau],
        );

        return ['id' => $id, 'seq' => $seq];
    }

    /**
     * Leaves `pending` once. A row that is no longer pending (reclassified while its worker was paused) is not revived, and
     * what the late answer means is decided by the compare-and-set on the state, not by this row.
     */
    private function classify(string $dispatchId, string $outcome, ?int $httpStatus, ?string $errorCode, string $tenantId, string $attemptId): void
    {
        $code = $errorCode !== null && preg_match('/\A[A-Z_]{1,64}\z/D', $errorCode) === 1 ? $errorCode : null;
        $changed = $this->database->update(
            'UPDATE engine_dispatches SET outcome = ?, http_status = ?, error_code = ?, classified_at = clock_timestamp() '
            ."WHERE id = ? AND outcome = 'pending'",
            [$outcome, $httpStatus !== null && $httpStatus >= 100 && $httpStatus <= 599 ? $httpStatus : null, $code, $dispatchId],
        );
        if ($changed === 1 && $outcome === 'unknown') {
            $this->audit->record(AuditEvent::EngineDispatchUnknown, ActorType::System, $attemptId, [], null, $tenantId, 'unknown', $code);
        }
    }

    private function sealedMaterial(string $attemptId): string
    {
        $row = $this->database->selectOne('SELECT convert_from(request_material_enc, \'UTF8\') AS sealed FROM engine_preparations WHERE attempt_id = ?', [$attemptId]);

        return Row::of($row)->nullableString('sealed') ?? throw new RuntimeException('the request material has been removed');
    }

    /** @return array{document_version_id: string, storage_ref: string, document_sha256: string, policy: string, digest_algorithm: string, signature_algorithm: string, expires_at: string} */
    private function requestFields(Row $prep): array
    {
        $expires = Row::of($this->database->selectOne(
            "SELECT to_char(requested_expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS e FROM engine_preparations WHERE attempt_id = ?",
            [$prep->string('attempt_id')],
        ))->string('e');

        return [
            'document_version_id' => $prep->string('document_version_id'), 'storage_ref' => $prep->string('storage_ref'),
            'document_sha256' => $prep->string('document_sha256'), 'policy' => $prep->string('policy'),
            'digest_algorithm' => $prep->string('digest_algorithm'), 'signature_algorithm' => $prep->string('signature_algorithm'),
            'expires_at' => $expires,
        ];
    }
}
