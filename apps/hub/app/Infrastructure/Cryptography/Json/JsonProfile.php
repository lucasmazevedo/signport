<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Json;

use InvalidArgumentException;

/**
 * Resource limits and numeric domain of one parse. There is no unlimited profile.
 */
final readonly class JsonProfile
{
    public const int DEPTH_CEILING = 512;

    private function __construct(public int $maxBytes, public int $maxDepth, public bool $integersOnly) {}

    /**
     * JWS header and claims (SPEC §8.5, RS-01..RS-05): 6144 decoded bytes, depth 64, every number a plain safe
     * integer literal.
     */
    public static function authorization(): self
    {
        return new self(6144, 64, true);
    }

    /** General JSON for RFC 8785: any finite IEEE 754 number. */
    public static function generic(int $maxBytes, int $maxDepth = 64): self
    {
        if ($maxBytes < 1 || $maxDepth < 1 || $maxDepth > self::DEPTH_CEILING) {
            throw new InvalidArgumentException('invalid parse limits');
        }

        return new self($maxBytes, $maxDepth, false);
    }
}
