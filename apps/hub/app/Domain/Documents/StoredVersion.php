<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** The result of an intake: the document, and the immutable version that was stored. */
final readonly class StoredVersion
{
    public function __construct(public string $documentId, public ImmutableVersion $version) {}
}
