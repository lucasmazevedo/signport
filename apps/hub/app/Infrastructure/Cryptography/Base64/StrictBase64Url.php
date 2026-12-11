<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Base64;

use InvalidArgumentException;
use SensitiveParameter;

/**
 * Canonical unpadded Base64url (RFC 4648 §5, RFC 7515 §2; RS-01): the alphabet only, no padding or whitespace,
 * a possible length and zero unused bits, so every byte string has exactly one accepted spelling.
 */
final class StrictBase64Url
{
    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function decode(#[SensitiveParameter] string $text): string
    {
        // Accepted iff re-encoding gives the input back. That single comparison refuses padding, whitespace, the
        // standard alphabet, impossible lengths and non-zero unused bits: encode() produces none of them.
        $bytes = base64_decode(strtr($text, '-_', '+/'), true);
        if ($bytes === false || self::encode($bytes) !== $text) {
            throw new InvalidArgumentException('not canonical unpadded Base64url');
        }

        return $bytes;
    }
}
