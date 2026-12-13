<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\DomainRefused;
use App\Domain\Installation\OperatingMode;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * What the bound signer may see about one attempt (plan §9.2, §15.4; D-A10): the browser-visible query after a lost
 * or unknown response. Read-only: a passed authorization deadline is shown as expired without being written, and no decision
 * depends on this view.
 */
final readonly class AttemptStatus
{
    public function __construct(private Connection $database, private TenantContext $tenancy, private OperatingMode $operatingMode) {}

    /**
     * @return array{status: string, reason: ?string, authorization: ?string}
     *
     * @throws DomainRefused not the bound signer's attempt, or no usable operating mode
     */
    public function of(Actor $actor, string $attemptId): array
    {
        $refusal = $this->operatingMode->modeRefusalReason();
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }

        return Locks::decision($this->database, function () use ($actor, $attemptId): array {
            $membership = $this->tenancy->requireActiveMembership($actor);
            $row = Row::of($this->database->selectOne(
                'SELECT a.status, a.failure_code, '
                ."(SELECT CASE WHEN l.status = 'issued' AND l.expires_at <= clock_timestamp() THEN 'expired' ELSE l.status END "
                .'FROM local_authorizations l WHERE l.tenant_id = a.tenant_id AND l.attempt_id = a.id '
                .'ORDER BY l.issued_at DESC, l.id DESC LIMIT 1) AS authorization_status '
                .'FROM signing_attempts a '
                .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
                .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ?',
                [$actor->tenantId, $attemptId, $membership->id],
            ) ?? throw DomainRefused::notFound());

            return ['status' => $row->string('status'), 'reason' => $row->nullableString('failure_code'),
                'authorization' => $row->nullableString('authorization_status')];
        });
    }
}
