<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

/** What the Hub itself holds about one selection, handed to the step that runs inside its transaction. */
final readonly class SelectionBinding
{
    public function __construct(
        public string $jti,
        public string $tenantId,
        public string $requestId,
        public string $membershipId,
        public string $documentId,
        public string $documentVersionId,
        public string $instanceId,
        public string $origin,
        public int $restoreEpoch,
        public int $issuedAt,
        public int $expiresAt,
    ) {}
}
