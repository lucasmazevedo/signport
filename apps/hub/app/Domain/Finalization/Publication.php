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
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Outbox\Outbox;
use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;
use LogicException;

/**
 * The one transaction in which a validated artifact becomes the result: the artifact is published, the finalization
 * and the attempt end `signed`, the request closes, the reserved use is captured once, and the audit event and the
 * outbox event are written. The database refuses every one of those steps unless its own conditions hold (a latest
 * `valid` report for this artifact, certificate and policy; an open request; an attempt without hold in the current
 * epoch and generation), so this code can fail to publish but cannot publish what the rows do not allow.
 *
 * Lock order: the request first (it changes, so no later upgrade), then the attempt, the preparation, the finalization,
 * and the usage row last.
 */
final readonly class Publication
{
    /** SQLSTATE of the database refusal for a publication at or after the finalization deadline. */
    private const string WINDOW_CLOSED = 'SP001';

    public function __construct(
        private Connection $database,
        private InstallationIdentity $identity,
        private AttemptOutcomes $outcomes,
        private AuditRecorder $audit,
        private Outbox $outbox,
        private OperatingMode $operatingMode,
    ) {}

    /** @return bool false when a condition no longer holds and nothing was changed */
    public function publish(string $tenantId, string $attemptId, string $leaseToken, string $holder): bool
    {
        $installation = $this->identity->current();
        if ($installation->serviceState !== ServiceState::Serving) {
            return false;
        }

        $decide = function () use ($tenantId, $attemptId, $leaseToken, $holder, $installation): bool {
            $scope = [$tenantId, $attemptId];
            $request = $this->database->selectOne(
                'SELECT r.id, r.status, r.document_version_id FROM signing_requests r JOIN signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id '
                .'WHERE a.tenant_id = ? AND a.id = ? FOR NO KEY UPDATE OF r',
                $scope,
            );
            $attempt = $this->database->selectOne(
                'SELECT status, integrity_hold, restore_epoch, integrity_generation FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE',
                $scope,
            );
            $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', $scope);
            $finalization = $this->database->selectOne(
                "SELECT state FROM signing_finalizations WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND lease_until > clock_timestamp() AND state = 'validating' FOR NO KEY UPDATE",
                [$tenantId, $attemptId, $leaseToken],
            );
            if ($request === null || $attempt === null || $finalization === null) {
                return false;
            }
            $a = Row::of($attempt);
            $requestRow = Row::of($request);
            if ($a->string('status') !== 'signing' || $a->bool('integrity_hold') || $requestRow->string('status') !== 'open'
                || $a->int('restore_epoch') !== $installation->restoreEpoch || $a->int('integrity_generation') !== $installation->integrityGeneration
                || $this->outcomes->hasUnclearedIncident($tenantId, $attemptId)) {
                return false;
            }
            $report = $this->database->selectOne(
                'SELECT id, decision, trust_bundle_version FROM validation_reports WHERE tenant_id = ? AND attempt_id = ? ORDER BY round DESC LIMIT 1',
                $scope,
            );
            if ($report === null || Row::of($report)->nullableString('decision') !== 'valid'
                || ! TrustBundle::admissible(Row::of($report)->nullableString('trust_bundle_version'), $this->operatingMode->mode())) {
                return false;
            }
            // Read after the row locks, from the database clock; the triggers enforce the same bound.
            if ($this->database->selectOne('SELECT 1 FROM signing_finalizations WHERE tenant_id = ? AND attempt_id = ? AND finalization_deadline > clock_timestamp()', $scope) === null) {
                return false;
            }
            $published = $this->database->update(
                'UPDATE signed_artifacts SET validation_report_id = ?, published_at = clock_timestamp() WHERE tenant_id = ? AND attempt_id = ? AND published_at IS NULL',
                [Row::of($report)->string('id'), $tenantId, $attemptId],
            );
            $finished = $this->database->update(
                "UPDATE signing_finalizations SET state = 'published', lease_token = NULL, lease_until = NULL WHERE tenant_id = ? AND attempt_id = ? AND lease_token = ? AND state = 'validating'",
                [$tenantId, $attemptId, $leaseToken],
            );
            $signed = $this->database->update(
                "UPDATE signing_attempts SET status = 'signed', state_version = state_version + 1 WHERE tenant_id = ? AND id = ? AND status = 'signing' AND NOT integrity_hold",
                $scope,
            );
            $closed = $this->database->update(
                "UPDATE signing_requests SET status = 'closed' WHERE tenant_id = ? AND id = ? AND status = 'open'",
                [$tenantId, $requestRow->string('id')],
            );
            if ([$published, $finished, $signed, $closed] !== [1, 1, 1, 1]) {
                throw new LogicException('a publication changes exactly its own rows');
            }
            $this->capture($tenantId, $requestRow->string('id'));
            $this->audit->record(AuditEvent::SignaturePublished, ActorType::System, $attemptId, ['reason' => 'holder_'.$holder], null, $tenantId);
            $this->outbox->enqueueHeld('signature.signed', 'signature.signed:'.$attemptId, [
                'tenant_id' => $tenantId, 'request_id' => $requestRow->string('id'), 'attempt_id' => $attemptId,
            ]);

            // Last statement: the deadline is checked again after every lock wait, the usage row included.
            $this->database->statement('SET CONSTRAINTS signed_artifacts_deadline_at_end IMMEDIATE');

            return true;
        };

        try {
            return Locks::decision($this->database, $decide);
        } catch (QueryException $refused) {
            if ($refused->getCode() !== self::WINDOW_CLOSED) {
                throw $refused;
            }

            return false;
        }
    }

    /** Exactly one capture when the request holds a reservation; a request without one has nothing to capture. */
    private function capture(string $tenantId, string $requestId): void
    {
        $usage = $this->database->selectOne('SELECT state FROM signing_usage WHERE tenant_id = ? AND request_id = ? FOR NO KEY UPDATE', [$tenantId, $requestId]);
        if ($usage === null) {
            return;
        }
        $captured = Row::of($usage)->string('state') === 'reserved' ? $this->database->update(
            "UPDATE signing_usage SET state = 'captured', settled_at = clock_timestamp() WHERE tenant_id = ? AND request_id = ? AND state = 'reserved'",
            [$tenantId, $requestId],
        ) : 0;
        if ($captured !== 1) {
            throw new LogicException('a reserved use is captured once');
        }
    }
}
