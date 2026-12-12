<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Infrastructure\Database\Row;

/** The signing context as read at the decision instant, after the last lock. */
final readonly class IssuanceContext
{
    /** @param list<string> $authorizationStatuses of the attempt */
    public function __construct(public Row $row, public array $authorizationStatuses, public int $newestIssuedMicros) {}
}
