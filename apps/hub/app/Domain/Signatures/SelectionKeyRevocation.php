<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Engine\AttemptOutcomes;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * What the revocation of a key takes with it: every accepted selection issued under it is withdrawn, and an attempt of
 * that request whose authorization was not consumed yet is cancelled first. An attempt past consumption keeps its
 * selection: the key operation may already have happened, and the database never withdraws a selection under an attempt.
 * One transaction per request, so that it can be repeated after an interruption.
 */
final readonly class SelectionKeyRevocation
{
    /** Attempts that no consumption has passed yet: the only ones a withdrawal may end. */
    private const string OPEN = "('preparing', 'awaiting_consent', 'awaiting_signature')";

    public function __construct(private Connection $database, private AttemptOutcomes $attempts, private AuditRecorder $audit) {}

    /** Called by the key lifecycle, which holds F0 exclusively. */
    public function ofKey(string $kid): void
    {
        $affected = $this->database->select(
            'SELECT s.tenant_id, s.signing_request_id FROM selection_authorizations s '
            ."WHERE s.status = 'accepted' AND s.kid = ? AND NOT EXISTS (SELECT 1 FROM signing_attempts a "
            .'WHERE a.tenant_id = s.tenant_id AND a.signing_request_id = s.signing_request_id '
            ."AND a.status NOT IN ('failed', 'cancelled', 'expired') AND a.status NOT IN ".self::OPEN.') '
            .'ORDER BY s.signing_request_id',
            [$kid],
        );
        foreach ($affected as $found) {
            $row = Row::of($found);
            $this->withdraw($row->string('tenant_id'), $row->string('signing_request_id'), $kid);
        }
    }

    private function withdraw(string $tenantId, string $requestId, string $kid): void
    {
        Locks::decision($this->database, function () use ($tenantId, $requestId, $kid): void {
            $scope = [$tenantId, $requestId];
            // The lock of issuance and acceptance; StartAttempt takes it shared.
            $this->database->select('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', $scope);
            $attempts = $this->database->select(
                'SELECT id, status FROM signing_attempts WHERE tenant_id = ? AND signing_request_id = ? '
                ."AND status NOT IN ('failed', 'cancelled', 'expired') ORDER BY id FOR NO KEY UPDATE",
                $scope,
            );
            foreach ($attempts as $found) {
                $attempt = Row::of($found);
                // Consumed meanwhile: the selection stays with it.
                if (! in_array($attempt->string('status'), ['preparing', 'awaiting_consent', 'awaiting_signature'], true)) {
                    return;
                }
            }
            foreach ($attempts as $found) {
                $this->attempts->cancelForRevokedKey($tenantId, Row::of($found)->string('id'));
            }
            $withdrawn = $this->database->select(
                "UPDATE selection_authorizations SET status = 'revoked', revoked_at = clock_timestamp(), revocation_reason = ? "
                ."WHERE tenant_id = ? AND signing_request_id = ? AND status = 'accepted' AND kid = ? RETURNING jti",
                [SelectionInvalidationReason::KeyRevoked->value, $tenantId, $requestId, $kid],
            );
            foreach ($withdrawn as $found) {
                $this->audit->record(AuditEvent::SelectionInvalidated, ActorType::Operator, $requestId,
                    ['jti' => Row::of($found)->string('jti'), 'reason' => SelectionInvalidationReason::KeyRevoked->value, 'kid' => $kid], null, $tenantId);
            }
        });
    }
}
