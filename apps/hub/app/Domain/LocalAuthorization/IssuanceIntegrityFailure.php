<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use RuntimeException;

/**
 * The persisted rows do not make claims that satisfy the contract and its consistency rules (plan §11 step 4). Not a
 * refusal of an ineligible request: it answers 500 and is audited as an integrity event. It carries only a reason
 * code and never chains the cause, whose trace could hold claims.
 */
final class IssuanceIntegrityFailure extends RuntimeException
{
    public function __construct(public readonly string $reason)
    {
        parent::__construct("authorization claims failed integrity: {$reason}");
    }
}
