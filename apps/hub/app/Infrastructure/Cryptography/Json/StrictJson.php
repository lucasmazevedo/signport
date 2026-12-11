<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Json;

use SensitiveParameter;

/**
 * Strict RFC 8259 parser (I-JSON). Rejects a byte order mark, malformed UTF-8 (including overlong forms and
 * encoded surrogates), duplicate member names after unescaping, unpaired or misordered surrogate escapes,
 * numbers that are not finite, nesting beyond the profile and anything after the value. In the integer profile
 * every number must be a plain integer literal with a safe-integer value, so nothing becomes valid by rounding.
 *
 * Values: JsonObject, list arrays, string, int (plain integer literals within ±(2^53−1)), float, bool, null.
 */
final class StrictJson
{
    public const int MAX_SAFE_INTEGER = 9007199254740991;

    private int $offset = 0;

    private readonly int $length;

    private function __construct(#[SensitiveParameter] private readonly string $input, private readonly JsonProfile $profile)
    {
        $this->length = strlen($input);
    }

    public static function decode(#[SensitiveParameter] string $input, JsonProfile $profile): mixed
    {
        if (strlen($input) > $profile->maxBytes) {
            throw new StrictJsonException(StrictJsonError::TooLarge);
        }
        if (str_starts_with($input, "\xEF\xBB\xBF")) {
            throw new StrictJsonException(StrictJsonError::ByteOrderMark);
        }
        if (preg_match('//u', $input) !== 1) {
            throw new StrictJsonException(StrictJsonError::Encoding);
        }

        $parser = new self($input, $profile);
        $value = $parser->value(0);
        $parser->whitespace();
        if ($parser->offset !== $parser->length) {
            $parser->fail(StrictJsonError::Syntax);
        }

        return $value;
    }

    private function fail(StrictJsonError $error): never
    {
        throw new StrictJsonException($error, $this->offset);
    }

    private function whitespace(): void
    {
        $this->offset += strspn($this->input, " \t\n\r", $this->offset);
    }

    private function peek(): string
    {
        return $this->offset < $this->length ? $this->input[$this->offset] : '';
    }

    private function expect(string $byte): void
    {
        if ($this->peek() !== $byte) {
            $this->fail(StrictJsonError::Syntax);
        }
        $this->offset++;
    }

    /** @param int $depth depth of the enclosing container; 0 at the top level */
    private function value(int $depth): mixed
    {
        $this->whitespace();
        $byte = $this->peek();
        if ($byte === '{' || $byte === '[') {
            if ($depth >= $this->profile->maxDepth) {
                $this->fail(StrictJsonError::TooDeep);
            }
            $this->offset++;

            return $byte === '{' ? $this->object($depth + 1) : $this->array($depth + 1);
        }
        if ($byte === '"') {
            return $this->string();
        }
        foreach (['true' => true, 'false' => false, 'null' => null] as $literal => $value) {
            if (substr_compare($this->input, $literal, $this->offset, strlen($literal)) === 0) {
                $this->offset += strlen($literal);

                return $value;
            }
        }

        return $this->number();
    }

    private function object(int $depth): JsonObject
    {
        $members = [];
        $seen = [];
        $this->whitespace();
        if ($this->peek() === '}') {
            $this->offset++;

            return JsonObject::fromMembers([]);
        }
        while (true) {
            $this->whitespace();
            if ($this->peek() !== '"') {
                $this->fail(StrictJsonError::Syntax);
            }
            $name = $this->string();
            // The prefix keeps numeric names from becoming integer array keys.
            if (isset($seen['k:'.$name])) {
                $this->fail(StrictJsonError::DuplicateMember);
            }
            $seen['k:'.$name] = true;
            $this->whitespace();
            $this->expect(':');
            $members[] = [$name, $this->value($depth)];
            $this->whitespace();
            if ($this->peek() === ',') {
                $this->offset++;

                continue;
            }
            $this->expect('}');

            return JsonObject::fromMembers($members);
        }
    }

    /** @return list<mixed> */
    private function array(int $depth): array
    {
        $items = [];
        $this->whitespace();
        if ($this->peek() === ']') {
            $this->offset++;

            return $items;
        }
        while (true) {
            $items[] = $this->value($depth);
            $this->whitespace();
            if ($this->peek() === ',') {
                $this->offset++;

                continue;
            }
            $this->expect(']');

            return $items;
        }
    }

    private function string(): string
    {
        $this->offset++;
        $result = '';
        while (true) {
            $plain = strcspn($this->input, "\"\\\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F", $this->offset);
            $result .= substr($this->input, $this->offset, $plain);
            $this->offset += $plain;
            $byte = $this->peek();
            if ($byte === '"') {
                $this->offset++;

                return $result;
            }
            if ($byte !== '\\') {
                $this->fail($byte === '' ? StrictJsonError::Syntax : StrictJsonError::ControlCharacter);
            }
            $result .= $this->escape();
        }
    }

    private function escape(): string
    {
        $this->offset++;
        $byte = $this->peek();
        $this->offset++;
        $simple = ['"' => '"', '\\' => '\\', '/' => '/', 'b' => "\x08", 'f' => "\x0C", 'n' => "\n", 'r' => "\r", 't' => "\t"];
        if (isset($simple[$byte])) {
            return $simple[$byte];
        }
        if ($byte !== 'u') {
            $this->fail(StrictJsonError::Syntax);
        }
        $unit = $this->hexUnit();
        if ($unit >= 0xDC00 && $unit <= 0xDFFF) {
            $this->fail(StrictJsonError::Surrogate);
        }
        if ($unit >= 0xD800 && $unit <= 0xDBFF) {
            if (substr($this->input, $this->offset, 2) !== '\\u') {
                $this->fail(StrictJsonError::Surrogate);
            }
            $this->offset += 2;
            $low = $this->hexUnit();
            if ($low < 0xDC00 || $low > 0xDFFF) {
                $this->fail(StrictJsonError::Surrogate);
            }
            $unit = 0x10000 + (($unit - 0xD800) << 10) + ($low - 0xDC00);
        }

        return (string) mb_chr($unit, 'UTF-8');
    }

    private function hexUnit(): int
    {
        $hex = substr($this->input, $this->offset, 4);
        if (strlen($hex) !== 4 || strspn($hex, '0123456789abcdefABCDEF') !== 4) {
            $this->fail(StrictJsonError::Syntax);
        }
        $this->offset += 4;

        return (int) hexdec($hex);
    }

    private function number(): int|float
    {
        if (preg_match('/-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/A', $this->input, $match, 0, $this->offset) !== 1) {
            $this->fail(StrictJsonError::Syntax);
        }
        $literal = $match[0];
        $value = (float) $literal;
        if (! is_finite($value)) {
            $this->fail(StrictJsonError::NonFinite);
        }
        $plain = strpbrk($literal, '.eE') === false;
        // The conversion rounds to the nearest double, so an unsafe integer never compares as safe.
        $safe = $plain && abs($value) <= self::MAX_SAFE_INTEGER;
        if ($this->profile->integersOnly && ! $safe) {
            $this->fail(StrictJsonError::NotAPlainInteger);
        }
        $this->offset += strlen($literal);

        return $safe ? (int) $literal : $value;
    }
}
