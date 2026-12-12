<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;

/** Request bodies are always RFC 8785 canonical text built from a JsonObject, never from json_encode. */
final class StrictJsonSerializer
{
    /** @param  array<string, mixed>  $members */
    public static function object(array $members): string
    {
        return Jcs::canonicalize(JsonObject::fromMap($members));
    }
}
