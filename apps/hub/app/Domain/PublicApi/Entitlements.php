<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\DomainRefused;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * The entitlement foundation (architecture §8.2): asked when a signing request is created, settled when it ends.
 * SIGNPORT_DEPLOYMENT is `self_hosted` or `cloud`, with no default, and is recorded with the first request. Self-hosted
 * allows everything and counts; Cloud without a working provider refuses new requests; the development provider exists
 * only in development and testing. No price, no ledger, no money, and never a security check.
 */
final readonly class Entitlements
{
    public function __construct(private Connection $database, private OperatingMode $operatingMode) {}

    /** Inside the transaction that creates the request. @throws DomainRefused unavailable */
    public function reserve(string $tenantId, string $requestId): void
    {
        $deployment = config('signport.deployment');
        if ($deployment !== 'self_hosted' && $deployment !== 'cloud') {
            throw DomainRefused::unavailable('the deployment is not configured');
        }
        $this->database->insert('INSERT INTO deployment_record (deployment) VALUES (?) ON CONFLICT (singleton) DO NOTHING', [$deployment]);
        if (Row::of($this->database->selectOne('SELECT deployment FROM deployment_record'))->string('deployment') !== $deployment) {
            throw DomainRefused::unavailable('the deployment differs from the recorded one');
        }
        if ($deployment === 'cloud') {
            $this->requireDevelopmentCredit($tenantId);
        }
        $this->database->insert("INSERT INTO signing_usage (request_id, tenant_id, state) VALUES (?, ?, 'reserved')", [$requestId, $tenantId]);
    }

    /** Inside the transaction that ends the request without a signature. */
    public function release(string $requestId): void
    {
        $this->database->update(
            "UPDATE signing_usage SET state = 'released', settled_at = clock_timestamp() WHERE request_id = ? AND state = 'reserved'",
            [$requestId],
        );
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
