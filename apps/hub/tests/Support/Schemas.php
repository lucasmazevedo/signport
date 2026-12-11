<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Infrastructure\Contracts\SchemaValidator;

/** Canonical protocol paths, and the production schema validator. */
final class Schemas
{
    public const string BASE = 'https://signport.invalid/schemas/';

    public static function protocolPath(string $relative = ''): string
    {
        return dirname(__DIR__, 4).'/packages/protocol/'.$relative;
    }

    public static function validator(): SchemaValidator
    {
        return new SchemaValidator(self::protocolPath('schemas'));
    }
}
