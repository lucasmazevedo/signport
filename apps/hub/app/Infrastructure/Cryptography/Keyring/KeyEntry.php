<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Keyring;

use InvalidArgumentException;

/** What the keyring remembers of a kid for ever: which key it named, and where that key belongs. */
final readonly class KeyEntry
{
    /** An 80-bit random kid, never reused (plan §14.4). Also the only form that may become a file name. */
    private const string KID = '/\Ak[0-9]{8}-[0-9a-f]{20}\z/';

    public function __construct(public string $kid, public string $thumbprint, public string $environment)
    {
        if (! self::isKid($kid) || preg_match('/\A[A-Za-z0-9_-]{43}\z/', $thumbprint) !== 1
            || preg_match('/\A[a-z]{1,16}\z/', $environment) !== 1) {
            throw new InvalidArgumentException('invalid key entry');
        }
    }

    public static function newKid(): string
    {
        return 'k'.gmdate('Ymd').'-'.bin2hex(random_bytes(10));
    }

    public static function isKid(string $kid): bool
    {
        return preg_match(self::KID, $kid) === 1;
    }
}
