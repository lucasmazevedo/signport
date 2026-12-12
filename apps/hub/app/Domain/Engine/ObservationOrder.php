<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

/** A classification applies only to strictly ordered observations of one preparation in one epoch. */
final class ObservationOrder
{
    public static function incident(string $earlier, string $later): ?string
    {
        if ($earlier === $later) {
            return null;
        }

        return match ($earlier) {
            'not_found' => 'unexplained_reappearance',
            default => match (true) {
                $later === 'not_found' => 'unexplained_absence',
                $earlier === 'prepared' => null,
                $earlier === 'completing' && in_array($later, ['completed', 'failed'], true) => null,
                default => 'state_regression',
            },
        };
    }
}
