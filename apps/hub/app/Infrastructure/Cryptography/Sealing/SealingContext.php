<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Sealing;

use InvalidArgumentException;

/** Everything a sealed issuance response is bound to; changing any of it makes the envelope unopenable. */
final readonly class SealingContext
{
    public function __construct(
        public string $installationId,
        public int $restoreEpoch,
        public string $authorizationId,
        public string $jti,
        public string $tenantId,
        public string $membershipId,
        public string $idempotencyRecordId,
    ) {
        if ($restoreEpoch < 0 || $restoreEpoch > 0xFFFFFFFF) {
            throw new InvalidArgumentException('restore epoch out of range');
        }
        foreach ([$installationId, $authorizationId, $jti, $tenantId, $membershipId, $idempotencyRecordId] as $uuid) {
            if (! Uuid::isCanonical($uuid)) {
                throw new InvalidArgumentException('not a canonical UUID');
            }
        }
    }

    /** Fixed-width binary AAD, format version 1 (plan §15.1). No JSON and no canonicalizer. */
    public function aad(string $sealingKeyId): string
    {
        return "signport.sealed-issue-response.v1\0"
            .Uuid::toBytes($this->installationId)
            .pack('N', $this->restoreEpoch)
            .Uuid::toBytes($this->authorizationId)
            .Uuid::toBytes($this->jti)
            .Uuid::toBytes($this->tenantId)
            .Uuid::toBytes($this->membershipId)
            .Uuid::toBytes($this->idempotencyRecordId)
            .Uuid::toBytes($sealingKeyId);
    }
}
