<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** A document as a list shows it: private name, current (highest) version, and the times. */
final readonly class DocumentSummary
{
    public function __construct(
        public string $id,
        public string $fileName,
        public string $typeLabel,
        public string $createdAt,
        public ?string $archivedAt,
        public int $versionNumber,
        public int $sizeBytes,
        public string $currentVersionAt,
    ) {}
}
