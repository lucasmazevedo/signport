<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Sealing;

use InvalidArgumentException;

/** Canonical lowercase UUID (common.schema.json) to its 16 bytes, for the fixed-width AAD. */
final class Uuid
{
    public static function isCanonical(string $uuid): bool
    {
        return preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/', $uuid) === 1;
    }

    public static function toBytes(string $uuid): string
    {
        if (! self::isCanonical($uuid)) {
            throw new InvalidArgumentException('not a canonical UUID');
        }

        return (string) hex2bin(str_replace('-', '', $uuid));
    }
}
