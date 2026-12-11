<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Files;

/** Where private state may live: an absolute, normalized path outside the repository (and so the web root). */
final class PrivateLocation
{
    public static function refusalReason(string $path, string $repository): ?string
    {
        if (preg_match('#\A(/[^/\x00-\x1F\x7F]+)+\z#', $path) !== 1 || preg_match('#/\.{1,2}(/|\z)#', $path) === 1) {
            return 'must be an absolute, normalized path';
        }
        for ($existing = $path; ($real = realpath($existing)) === false; $existing = dirname($existing));
        $real = rtrim($real.substr($path, strlen($existing)), '/');

        return self::within($real, (string) realpath($repository)) ? 'must be outside the repository' : null;
    }

    public static function within(string $path, string $directory): bool
    {
        return str_starts_with($path.'/', rtrim($directory, '/').'/');
    }
}
