<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Files;

use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;

/**
 * A versioned state file: RFC 8785 JSON with a SHA-256 of its other members. The checksum detects corruption and
 * truncation; it is not authentication (whoever can write the directory can also recompute it).
 */
final class ChecksummedDocument
{
    private const int VERSION = 1;

    /** @param array<string, mixed> $members */
    public static function encode(array $members): string
    {
        $members = ['version' => self::VERSION, ...$members];

        return Jcs::canonicalize(JsonObject::fromMap([...$members, 'sha256' => hash('sha256', Jcs::canonicalize(JsonObject::fromMap($members)))]));
    }

    /** @return array<string, mixed> the members, without version and checksum */
    public static function decode(string $bytes): array
    {
        try {
            $document = StrictJson::decode($bytes, JsonProfile::generic(1 << 20));
        } catch (StrictJsonException) {
            throw new FileProblem('malformed state file');
        }
        if (! $document instanceof JsonObject || $document->get('version') !== self::VERSION) {
            throw new FileProblem('malformed state file');
        }
        $members = [];
        foreach ($document->members() as [$name, $value]) {
            if ($name !== 'version' && $name !== 'sha256') {
                $members[$name] = $value;
            }
        }
        // One accepted spelling: this also compares the checksum.
        if (self::encode($members) !== $bytes) {
            throw new FileProblem('state file checksum mismatch');
        }

        return $members;
    }
}
