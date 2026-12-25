<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

/**
 * What a signer may know of a request assigned to them: the file name of the exact version bound to it, the number of
 * that version, the purpose, the state, the deadline and how far the latest attempt got. Nothing of the tenant, of its other documents or of other requests.
 */
final readonly class AssignedRequest
{
    public function __construct(
        public string $id,
        public string $fileName,
        public int $versionNumber,
        public int $sizeBytes,
        public string $purpose,
        public string $status,
        public string $versionAt,
        public bool $ownDocument,
        public ?string $expiresAt,
        public ?string $attempt,
        public ?string $attemptId,
        public bool $resultReceived,
        public ?string $returnUrl,
        public string $resultState = 'awaiting_signature',
    ) {}
}
