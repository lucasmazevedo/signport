<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

use App\Domain\Installation\Mode;

/** Which trust bundle may speak for this Hub: it must be named, and a laboratory one only in development and testing. */
final class TrustBundle
{
    public static function admissible(?string $version, ?Mode $mode): bool
    {
        if ($version === null || $version === '') {
            return false;
        }

        return ! str_starts_with(strtolower($version), 'lab-') || in_array($mode, [Mode::Development, Mode::Testing], true);
    }
}
