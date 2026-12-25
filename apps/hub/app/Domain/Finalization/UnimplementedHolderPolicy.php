<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;

/**
 * Fail-closed default: outside development and testing, publication has no holder evidence and does not proceed. In
 * those two modes a result is only a sandbox result (the API and the pages say so), and the verdict records that the
 * check did not run. It cannot be configured away: only a real implementation of the policy changes the answer.
 */
final readonly class UnimplementedHolderPolicy implements HolderPolicy
{
    public function __construct(private OperatingMode $operatingMode) {}

    public function evaluate(string $tenantId, string $attemptId): HolderVerdict
    {
        $sandbox = $this->operatingMode->modeRefusalReason() === null
            && in_array($this->operatingMode->mode(), [Mode::Development, Mode::Testing], true);

        return $sandbox ? HolderVerdict::SandboxNotEnforced : HolderVerdict::Missing;
    }
}
