<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/** The outcome of asking for a validation: an id, or nothing learned (the same key may be repeated). */
final readonly class ValidationStart
{
    private function __construct(public bool $accepted, public ?string $validationId, public bool $refused = false, public bool $later = false) {}

    public static function accepted(string $validationId): self
    {
        return new self(true, $validationId);
    }

    /** The Engine will not validate this request as asked. */
    public static function refused(): self
    {
        return new self(false, null, true);
    }

    /** Busy, unreachable, a rotated credential or no time left: repeated later with the same key, without counting. */
    public static function later(): self
    {
        return new self(false, null, false, true);
    }

    public static function unknown(): self
    {
        return new self(false, null);
    }
}
