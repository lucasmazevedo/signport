<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Infrastructure\Engine\Dto\Preparation;

/** What classifying one response decided: to stop, to bind a preparation, or to try again after a wait. */
final readonly class DispatchVerdict
{
    private function __construct(
        public ?CreateEnd $end,
        public ?DeleteEnd $deleteEnd,
        public ?Preparation $preparation,
        public ?float $retryAfter,
    ) {}

    public static function stop(CreateEnd $end): self
    {
        return new self($end, null, null, null);
    }

    public static function stopDelete(DeleteEnd $end): self
    {
        return new self(null, $end, null, null);
    }

    public static function bind(Preparation $preparation): self
    {
        return new self(null, null, $preparation, null);
    }

    public static function retry(?float $retryAfter): self
    {
        return new self(null, null, null, $retryAfter);
    }
}
