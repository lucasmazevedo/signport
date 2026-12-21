<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/** One leased finalization: every write of the worker is fenced by this token, so a taken-over lease changes nothing. */
final readonly class Work
{
    public function __construct(public string $tenantId, public string $attemptId, public string $token) {}
}
