<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;
use UnexpectedValueException;

/** Typed access to a body that the canonical schema already accepted; a shape surprise still fails closed. */
final class Fields
{
    public static function string(JsonObject $body, string $name): string
    {
        $value = $body->get($name);
        if (! is_string($value)) {
            throw new UnexpectedValueException('unexpected field type');
        }

        return $value;
    }

    public static function int(JsonObject $body, string $name): int
    {
        $value = $body->get($name);
        if (! is_int($value)) {
            throw new UnexpectedValueException('unexpected field type');
        }

        return $value;
    }

    public static function object(JsonObject $body, string $name): JsonObject
    {
        $value = $body->get($name);
        if (! $value instanceof JsonObject) {
            throw new UnexpectedValueException('unexpected field type');
        }

        return $value;
    }

    /** @return list<string> */
    public static function strings(JsonObject $body, string $name): array
    {
        $value = $body->get($name);
        if (! is_array($value)) {
            throw new UnexpectedValueException('unexpected field type');
        }
        $out = [];
        foreach ($value as $item) {
            if (! is_string($item)) {
                throw new UnexpectedValueException('unexpected field type');
            }
            $out[] = $item;
        }

        return $out;
    }
}
