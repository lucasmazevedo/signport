<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use Opis\JsonSchema\Validator;

/**
 * Offline validation against the canonical schemas with Opis (S-4b configuration).
 *
 * Opis asserts the "uri" format with stricter rules than AJV and rejects two values the canonical
 * HttpsUrl pattern accepts (IPv4-mapped IPv6, a final dot). The canonical contracts put shared structural
 * rules in patterns and treat "format" as validator-specific, so "uri" is narrowed to the one rule AJV
 * adds beyond the pattern: percent escapes must be well formed. "date-time" stays asserted.
 * Stages that validate Engine responses (A4a) must use this same configuration.
 */
final class Schemas
{
    public const string BASE = 'https://signport.invalid/schemas/';

    public static function protocolPath(string $relative = ''): string
    {
        return dirname(__DIR__, 4).'/packages/protocol/'.$relative;
    }

    public static function validator(): Validator
    {
        $validator = new Validator;
        $validator->resolver()?->registerPrefix(self::BASE, self::protocolPath('schemas/'));
        $validator->parser()->getFormatResolver()?->registerCallable(
            'string',
            'uri',
            static fn (string $value): bool => preg_match('/%(?![0-9A-Fa-f]{2})/', $value) !== 1,
        );

        return $validator;
    }
}
