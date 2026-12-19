<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** The exact bytes of a version, read only after their size and SHA-256 matched the record, with a safe download name. */
final readonly class VersionContent
{
    public function __construct(
        public string $bytes,
        public string $sha256,
        public int $versionNumber,
        public string $downloadName,
    ) {}
}
