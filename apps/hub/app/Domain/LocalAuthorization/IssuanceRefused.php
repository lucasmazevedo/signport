<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use RuntimeException;

/** The reason is for the operational log and the audit; a response carries only the code. */
final class IssuanceRefused extends RuntimeException
{
    public function __construct(public readonly IssuanceRefusal $refusal, public readonly string $reason)
    {
        parent::__construct("issuance refused: {$refusal->value} ({$reason})");
    }
}
