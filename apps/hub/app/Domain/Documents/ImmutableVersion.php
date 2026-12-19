<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

final readonly class ImmutableVersion
{
    public function __construct(
        public string $id,
        public string $tenantId,
        public int $versionNumber,
        public string $storageRef,
        public string $sha256,
        public int $sizeBytes,
        public string $displayLabel,
        public ?string $documentId = null,
    ) {}
}
