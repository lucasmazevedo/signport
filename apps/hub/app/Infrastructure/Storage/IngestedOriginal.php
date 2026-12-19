<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Storage;

/** What was stored from a stream: the SHA-256 and the size of exactly the bytes that were read. */
final readonly class IngestedOriginal
{
    public function __construct(public string $sha256, public int $sizeBytes) {}
}
