<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** One page of a listing. The cursor is only meaningful to the next call with the same filters; null means the last page. */
final readonly class DocumentPage
{
    /** @param list<DocumentSummary> $items */
    public function __construct(public array $items, public ?string $nextCursor) {}
}
