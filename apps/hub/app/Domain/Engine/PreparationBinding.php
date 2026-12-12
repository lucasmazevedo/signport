<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Infrastructure\Cryptography\Sealing\Uuid;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\Dto\Preparation;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Database\Connection;
use LogicException;

/**
 * The binding compare-and-set, Tx2 (plan §15.3). Exactly one of three mutually exclusive conditions applies, decided
 * under the attempt (L8) and the preparation (L10) after both are read again:
 *
 *  - eligible binding: a `reserved` reservation of a current, unheld, incident-free `preparing` attempt, a `prepared`
 *    Engine answer with enough life left: the preparation is bound and the attempt awaits consent;
 *  - historical or unresolved result: the id is recorded for cleanup, the attempt is unchanged;
 *  - cleanup-only binding: a `reserved` reservation that may no longer become eligible: the id is recorded for cleanup,
 *    the attempt is unchanged. A late success never reactivates an ineligible attempt.
 *
 * The same preparation id again is a no-op; another id is an incident and reconciliation.
 */
final readonly class PreparationBinding
{
    private const string RFC3339 = '/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})\z/D';

    /** The Engine's life left, in seconds, after which a preparation can still be consented and authorized (§9.3). */
    private const int MIN_ENGINE_LIFE = 60;

    private const int MIN_ATTEMPT_LIFE = 40;

    public function __construct(
        private Connection $database,
        private AttemptOutcomes $outcomes,
        private Checkpoints $checkpoints,
        private EngineObservations $observations,
    ) {}

    /**
     * Whether the answer repeats the stored request: document version, hash, algorithms, policy, certificate and
     * the requested expiry, and carries well-formed identifiers and instants. Inside the dispatch transaction.
     */
    public function echoes(Preparation $answer, Row $prep, Row $attempt): bool
    {
        if (! Uuid::isCanonical($answer->preparationId)
            || preg_match(self::RFC3339, $answer->expiresAt) !== 1 || preg_match(self::RFC3339, $answer->createdAt) !== 1) {
            return false;
        }
        if ($answer->documentVersionId !== $prep->string('document_version_id') || $answer->documentSha256 !== $prep->string('document_sha256')
            || $answer->digestAlgorithm !== $prep->string('digest_algorithm') || $answer->signatureAlgorithm !== $prep->string('signature_algorithm')
            || $answer->policy !== $prep->string('policy') || ! hash_equals((string) $attempt->nullableString('certificate_sha256'), $answer->certificateSha256)) {
            return false;
        }

        return Row::of($this->database->selectOne(
            'SELECT (?::timestamptz = requested_expires_at) AS same FROM engine_preparations WHERE attempt_id = ?',
            [$answer->expiresAt, $prep->string('attempt_id')],
        ))->bool('same');
    }

    public function bind(string $tenantId, string $attemptId, Preparation $answer, int $expectedStateVersion, ?int $requestSequence = null, ?int $responseSequence = null): CreateEnd
    {
        return Locks::decision($this->database, function () use ($tenantId, $attemptId, $answer, $expectedStateVersion, $requestSequence, $responseSequence): CreateEnd {
            $this->database->select('SELECT 1 FROM tenants WHERE id = ? FOR SHARE', [$tenantId]);
            $request = Row::of($this->database->selectOne('SELECT signing_request_id FROM signing_attempts WHERE tenant_id = ? AND id = ?', [$tenantId, $attemptId]));
            $this->database->select('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR SHARE', [$tenantId, $request->string('signing_request_id')]);
            $attempt = Row::of($this->database->selectOne('SELECT * FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenantId, $attemptId]));
            $prep = Row::of($this->database->selectOne('SELECT * FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE', [$tenantId, $attemptId]));
            $installation = Row::of($this->database->selectOne('SELECT service_state, restore_epoch, integrity_generation FROM installation'));
            $instant = Row::of($this->database->selectOne('SELECT clock_timestamp()::text AS t'))->string('t');

            $known = $prep->nullableString('preparation_id');
            if ($known !== null) {
                if (hash_equals($known, $answer->preparationId)) {
                    if ($prep->string('request_state') === 'bound' && $prep->int('restore_epoch') === $installation->int('restore_epoch')
                        && $requestSequence !== null && $responseSequence !== null && $requestSequence < $responseSequence) {
                        $this->observations->record($prep, $requestSequence, $responseSequence, 'observed', $answer->status, $answer);
                    }

                    return CreateEnd::AlreadyBound;
                }
                $this->outcomes->openIncident($tenantId, $attemptId, 'second_preparation');
                $this->outcomes->requireReconciliation($tenantId, $attemptId, 'second_preparation');

                return CreateEnd::ReconciliationRequired;
            }
            if (! $this->echoes($answer, $prep, $attempt)) {
                $this->outcomes->openIncident($tenantId, $attemptId, 'binding_mismatch');
                $this->outcomes->requireReconciliation($tenantId, $attemptId, 'binding_mismatch');

                return CreateEnd::Incident;
            }
            $this->checkpoints->reached('engine.in_bind');

            $state = $prep->string('request_state');
            if ($state === 'reserved' && $this->eligible($attempt, $prep, $installation, $answer, $instant, $expectedStateVersion)) {
                $this->database->update(
                    "UPDATE engine_preparations SET request_state = 'bound', preparation_id = ?, byte_range_digest_b64 = ?, "
                    .'signed_attributes_digest_b64 = ?, certificate_sha256 = ?, engine_created_at = ?::timestamptz, expires_at = ?::timestamptz '
                    ."WHERE tenant_id = ? AND attempt_id = ? AND request_state = 'reserved' AND preparation_id IS NULL",
                    [$answer->preparationId, $answer->byteRangeDigestBase64, $answer->signedAttributesDigestBase64, $answer->certificateSha256,
                        $answer->createdAt, $answer->expiresAt, $tenantId, $attemptId],
                );
                $moved = $this->database->update(
                    "UPDATE signing_attempts SET status = 'awaiting_consent', state_version = state_version + 1 "
                    ."WHERE tenant_id = ? AND id = ? AND status = 'preparing' AND state_version = ?",
                    [$tenantId, $attemptId, $expectedStateVersion],
                );
                if ($moved !== 1) {
                    throw new LogicException('the attempt changed under its own lock'); // rolls the binding back
                }

                if ($requestSequence !== null && $responseSequence !== null) {
                    $bound = Row::of($this->database->selectOne('SELECT * FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ?', [$tenantId, $attemptId]));
                    $this->observations->record($bound, $requestSequence, $responseSequence, 'observed', $answer->status, $answer);
                }

                return CreateEnd::Bound;
            }
            // Historical, unresolved, or a reservation that may not become eligible: cleanup only, attempt untouched.
            $this->database->update(
                "UPDATE engine_preparations SET request_state = 'bound_for_cleanup', preparation_id = ?, engine_created_at = ?::timestamptz, "
                .'expires_at = ?::timestamptz, cancel_requested_at = coalesce(cancel_requested_at, clock_timestamp()) '
                .'WHERE tenant_id = ? AND attempt_id = ? AND preparation_id IS NULL',
                [$answer->preparationId, $answer->createdAt, $answer->expiresAt, $tenantId, $attemptId],
            );

            return CreateEnd::CleanupOnly;
        }, writeInstallation: true);
    }

    private function eligible(Row $attempt, Row $prep, Row $installation, Preparation $answer, string $instant, int $expectedStateVersion): bool
    {
        $epoch = $installation->int('restore_epoch');
        if ($attempt->string('status') !== 'preparing' || $attempt->int('state_version') !== $expectedStateVersion || $attempt->bool('integrity_hold')
            || $installation->string('service_state') !== 'serving' || $attempt->int('restore_epoch') !== $epoch || $prep->int('restore_epoch') !== $epoch
            || $attempt->int('integrity_generation') !== $installation->int('integrity_generation')
            || $this->outcomes->hasUnclearedIncident($attempt->string('tenant_id'), $attempt->string('id'))
            || $answer->status !== 'prepared') {
            return false;
        }

        return Row::of($this->database->selectOne(
            'SELECT (?::timestamptz + make_interval(secs => ?) <= ?::timestamptz) AND (?::timestamptz + make_interval(secs => ?) <= ?::timestamptz) AS enough',
            [$instant, self::MIN_ENGINE_LIFE, $answer->expiresAt, $instant, self::MIN_ATTEMPT_LIFE, $attempt->string('expires_at')],
        ))->bool('enough');
    }
}
