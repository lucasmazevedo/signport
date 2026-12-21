<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/**
 * The boundary of the holder policy (H-1, MD-09, `expected_cpf`): the one question publication asks before it
 * publishes. The direction is approved but **not implemented**: no expected value is collected or stored, and no
 * certificate identity is compared. This interface is where that implementation will plug in; until then the
 * default binding answers honestly (see `UnimplementedHolderPolicy`).
 */
interface HolderPolicy
{
    public function evaluate(string $tenantId, string $attemptId): HolderVerdict;
}
