<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * Withdraws the live selection of one request, pending or accepted, so that the signer can select again, by an operator
 * or by the signer themselves. Nothing is
 * removed: the record says when and why, and its receipt stays. It only reduces trust, so it works in any operating
 * mode, and repeating it changes and records nothing. A request with an attempt under way keeps its selection: the
 * attempt is cancelled first. Naming the jti keeps a repetition from withdrawing a selection made afterwards.
 */
final readonly class SelectionInvalidation
{
    public function __construct(private Connection $database, private AuditRecorder $audit, private TenantContext $tenancy) {}

    /**
     * @param  string|null  $jti  withdraw only if this is the live selection, or was already withdrawn
     * @return int how many selections were withdrawn: 0 or 1
     *
     * @throws DomainRefused
     */
    public function invalidate(string $requestId, SelectionInvalidationReason $reason, ?string $jti = null): int
    {
        $this->requireIds($requestId, ...($jti === null ? [] : [$jti]));

        return $this->decide(null, $requestId, $reason, $jti);
    }

    /**
     * The signer's own withdrawal of the selection of their request. Only the bound signer, with an active membership,
     * finds it; a request of anyone else does not exist here. The jti is required, so a repetition that arrives late
     * never withdraws a newer selection.
     *
     * @return int 0 or 1
     *
     * @throws DomainRefused
     */
    public function withdraw(string $userId, string $requestId, string $jti): int
    {
        $this->requireIds($userId, $requestId, $jti);

        return $this->decide($userId, $requestId, SelectionInvalidationReason::SignerWithdrawn, $jti);
    }

    private function requireIds(string ...$ids): void
    {
        foreach ($ids as $id) {
            if (preg_match('/\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/', $id) !== 1) {
                throw DomainRefused::notFound();
            }
        }
    }

    private function decide(?string $userId, string $requestId, SelectionInvalidationReason $reason, ?string $jti): int
    {
        return Locks::decision($this->database, function () use ($userId, $requestId, $reason, $jti): int {
            // The lock of issuance and acceptance; StartAttempt takes it shared.
            if ($userId === null) {
                $tenantId = Row::of($this->database->selectOne('SELECT tenant_id FROM signing_requests WHERE id = ? FOR NO KEY UPDATE', [$requestId])
                    ?? throw DomainRefused::notFound())->string('tenant_id');
            } else {
                // Membership before the request, the order of issuance.
                $tenantId = Row::of($this->database->selectOne('SELECT tenant_id FROM signing_requests WHERE id = ?', [$requestId])
                    ?? throw DomainRefused::notFound())->string('tenant_id');
                $membership = $this->tenancy->requireActiveMembership(new Actor($tenantId, $userId));
                $status = Row::of($this->database->selectOne(
                    'SELECT status FROM signing_requests WHERE tenant_id = ? AND id = ? AND signer_membership_id = ? FOR NO KEY UPDATE',
                    [$tenantId, $requestId, $membership->id],
                ) ?? throw DomainRefused::notFound())->string('status');
                // The record of an ended request stays as it ended; an operator may still withdraw it.
                if ($status !== 'open') {
                    throw DomainRefused::conflict('the signing request is not open');
                }
            }
            $running = $this->database->selectOne(
                "SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND signing_request_id = ? AND status NOT IN ('failed', 'cancelled', 'expired')",
                [$tenantId, $requestId],
            );
            if ($running !== null) {
                throw DomainRefused::conflict('the request has an attempt under way');
            }
            if ($jti !== null) {
                // The live selection if there is one, so that only it matches; otherwise a withdrawn one of this jti.
                $named = $this->database->selectOne(
                    'SELECT jti FROM selection_authorizations WHERE tenant_id = ? AND signing_request_id = ? '
                    ."AND (status IN ('pending', 'accepted') OR (status = 'revoked' AND jti = ?)) "
                    ."ORDER BY (status IN ('pending', 'accepted')) DESC LIMIT 1",
                    [$tenantId, $requestId, $jti],
                );
                if ($named === null || Row::of($named)->string('jti') !== $jti) {
                    throw DomainRefused::conflict('that is not the live selection of the request');
                }
            }
            $withdrawn = $this->database->select(
                "UPDATE selection_authorizations SET status = 'revoked', settled_at = COALESCE(settled_at, clock_timestamp()), "
                .'revoked_at = clock_timestamp(), revocation_reason = ? '
                ."WHERE tenant_id = ? AND signing_request_id = ? AND status IN ('pending', 'accepted') RETURNING jti, kid",
                [$reason->value, $tenantId, $requestId],
            );
            foreach ($withdrawn as $found) {
                $row = Row::of($found);
                $kid = $row->nullableString('kid');
                $this->audit->record(AuditEvent::SelectionInvalidated, $userId === null ? ActorType::Operator : ActorType::User, $requestId,
                    ['jti' => $row->string('jti'), 'reason' => $reason->value, ...($kid === null ? [] : ['kid' => $kid])], $userId, $tenantId);
            }

            return count($withdrawn);
        });
    }
}
