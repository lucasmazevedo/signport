<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** What is shown of one immutable version. The storage reference is never part of it. */
final readonly class VersionInfo
{
    public function __construct(
        public int $number,
        public int $sizeBytes,
        public string $sha256,
        public string $createdAt,
    ) {}
}
