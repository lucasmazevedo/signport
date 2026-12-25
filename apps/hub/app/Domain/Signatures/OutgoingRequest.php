<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

/** An invitation the person sent from the App, as its sender sees it. */
final readonly class OutgoingRequest
{
    public function __construct(
        public string $id,
        public string $fileName,
        public int $versionNumber,
        public string $purpose,
        public string $status,
        public string $signerEmail,
        public string $createdAt,
        public string $expiresAt,
        public string $resultState = 'awaiting_signature',
    ) {}
}
