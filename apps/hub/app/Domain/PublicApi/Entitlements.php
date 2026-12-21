<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\Deployment;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * The entitlement foundation (architecture §8.2): asked when a signing request is created, settled when it ends (the
 * database releases the use of a cancelled request).
 * The deployment is the installation's (Deployment), recorded at its initialization. Self-hosted allows everything and
 * counts; Cloud without a working provider refuses new requests; the development provider exists
 * only in development and testing. No price, no ledger, no money, and never a security check.
 */
final readonly class Entitlements
{
    public function __construct(private Connection $database, private OperatingMode $operatingMode, private Deployment $deployment, private AuditRecorder $audit) {}

    /** Inside the transaction that creates the request. @throws DomainRefused unavailable */
    public function reserve(string $tenantId, string $requestId): void
    {
        $deployment = $this->deployment->serving();
        if ($deployment === 'cloud') {
            $this->requireDevelopmentCredit($tenantId);
        }
        $this->database->insert("INSERT INTO signing_usage (request_id, tenant_id, state) VALUES (?, ?, 'reserved')", [$requestId, $tenantId]);
    }

    /**
     * Ends the requests whose deadline passed with nothing in flight (D2): the request becomes `expired` and the database
     * releases its reserved use in that very statement, once; this code never writes a release. A request with an
     * attempt that has not ended keeps its use (the outcome may still be unknown), and the database refuses the
     * transition then, so a stale view changes nothing. Returns how many requests ended.
     */
    public function releaseExpired(int $limit = 100): int
    {
        $candidates = $this->database->select(
            "SELECT r.id, r.tenant_id FROM signing_requests r JOIN application_signing_requests a ON a.tenant_id = r.tenant_id AND a.request_id = r.id
             WHERE r.status IN ('awaiting_signer', 'open') AND a.expires_at <= clock_timestamp()
               AND NOT EXISTS (SELECT 1 FROM signing_attempts s WHERE s.tenant_id = r.tenant_id AND s.signing_request_id = r.id
                   AND s.status NOT IN ('failed', 'cancelled', 'expired'))
             ORDER BY r.id LIMIT ?",
            [$limit],
        );
        $ended = 0;
        foreach ($candidates as $candidate) {
            $found = Row::of($candidate);
            $ended += Locks::decision($this->database, function () use ($found): int {
                $scope = [$found->string('tenant_id'), $found->string('id')];
                // The row lock waits for an attempt that was being created; the guard then sees it.
                $this->database->select('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', $scope);
                $held = $this->database->selectOne(
                    "SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND signing_request_id = ? AND status NOT IN ('failed', 'cancelled', 'expired') LIMIT 1",
                    $scope,
                );
                if ($held !== null) {
                    return 0;
                }
                $changed = $this->database->update(
                    "UPDATE signing_requests SET status = 'expired' WHERE tenant_id = ? AND id = ? AND status IN ('awaiting_signer', 'open')",
                    $scope,
                );
                if ($changed === 1) {
                    $this->audit->record(AuditEvent::SigningRequestExpired, ActorType::System, $found->string('id'), [], null, $found->string('tenant_id'));
                }

                return $changed;
            });
        }

        return $ended;
    }

    /** What the workspace really uses: open reservations (an expired invitation no longer counts) and captured ones. */
    public function usage(string $tenantId): int
    {
        return Row::of($this->database->selectOne(
            "SELECT count(*)::int AS n FROM signing_usage u
             LEFT JOIN application_signing_requests a ON a.request_id = u.request_id
             LEFT JOIN signing_requests r ON r.id = u.request_id
             WHERE u.tenant_id = ? AND (u.state = 'captured' OR (u.state = 'reserved'
               AND NOT (r.status = 'awaiting_signer' AND a.expires_at <= clock_timestamp())))",
            [$tenantId],
        ))->int('n');
    }

    /** The only Cloud provider of this build is the development one, with synthetic credits. */
    private function requireDevelopmentCredit(string $tenantId): void
    {
        $development = $this->operatingMode->modeRefusalReason() === null
            && in_array($this->operatingMode->mode(), [Mode::Development, Mode::Testing], true);
        if (config('signport.entitlement_provider') !== 'development' || ! $development) {
            throw DomainRefused::unavailable('no entitlement provider');
        }
        // One tenant counts and reserves at a time.
        $this->database->select('SELECT pg_advisory_xact_lock(hashtextextended(?, 0))', ["entitlement|$tenantId"]);
        if ($this->usage($tenantId) >= config()->integer('signport.development_entitlement_credits')) {
            throw DomainRefused::unavailable('no development credit left');
        }
    }
}
