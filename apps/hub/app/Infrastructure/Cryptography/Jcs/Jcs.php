<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jcs;

use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use SensitiveParameter;

/**
 * RFC 8785 canonicalization over the whole JSON domain (D-A03, path A).
 *
 * Number serialization relies on PHP's shortest round-trip conversion (zend_dtoa mode 0), which var_export()
 * uses only when serialize_precision is -1; any other setting is refused (A0S-REV-02 conditions 4-5).
 */
final class Jcs
{
    /** Strict-parses the text, then canonicalizes. Numbers are IEEE 754 doubles, as RFC 8785 requires. */
    public static function canonicalizeText(#[SensitiveParameter] string $json, int $maxBytes = 1 << 20): string
    {
        return self::canonicalize(StrictJson::decode($json, JsonProfile::generic($maxBytes)));
    }

    /**
     * @param  mixed  $value  JsonObject, list array, string, int, float, bool or null; anything else, including an
     *                        associative array, is refused rather than guessed at
     */
    public static function canonicalize(mixed $value): string
    {
        if (ini_get('serialize_precision') !== '-1') {
            throw new JcsException('serialize_precision must be -1');
        }

        return self::serialize($value, 0);
    }

    private static function serialize(mixed $value, int $depth): string
    {
        if ($depth > JsonProfile::DEPTH_CEILING) {
            throw new JcsException('nesting too deep');
        }

        return match (true) {
            $value === null => 'null',
            $value === true => 'true',
            $value === false => 'false',
            is_int($value) => self::integer($value),
            is_float($value) => self::number($value),
            is_string($value) => self::string($value),
            is_array($value) => self::list($value, $depth),
            $value instanceof JsonObject => self::object($value, $depth),
            default => throw new JcsException('unsupported type'),
        };
    }

    /** @param array<mixed> $value */
    private static function list(array $value, int $depth): string
    {
        if (! array_is_list($value)) {
            throw new JcsException('an associative array is not a JSON array');
        }

        return '['.implode(',', array_map(fn (mixed $item): string => self::serialize($item, $depth + 1), $value)).']';
    }

    private static function object(JsonObject $value, int $depth): string
    {
        $sortable = [];
        foreach ($value->members() as [$name, $member]) {
            self::assertUtf8($name);
            // Comparing UTF-16BE bytes is comparing UTF-16 code units (RFC 8785 §3.2.3).
            $sortable[] = [(string) mb_convert_encoding($name, 'UTF-16BE', 'UTF-8'), $name, $member];
        }
        usort($sortable, static fn (array $a, array $b): int => strcmp($a[0], $b[0]));
        $parts = [];
        foreach ($sortable as [, $name, $member]) {
            $parts[] = self::string($name).':'.self::serialize($member, $depth + 1);
        }

        return '{'.implode(',', $parts).'}';
    }

    private static function assertUtf8(string $value): void
    {
        if (preg_match('//u', $value) !== 1) {
            throw new JcsException('invalid UTF-8');
        }
    }

    private static function string(string $value): string
    {
        self::assertUtf8($value);

        $escaped = preg_replace_callback('/[\x00-\x1F"\\\\]/', static fn (array $match): string => match ($match[0]) {
            '"' => '\\"',
            '\\' => '\\\\',
            "\x08" => '\\b',
            "\t" => '\\t',
            "\n" => '\\n',
            "\x0C" => '\\f',
            "\r" => '\\r',
            default => sprintf('\\u%04x', ord($match[0])),
        }, $value);

        return '"'.($escaped ?? throw new JcsException('escaping failed')).'"';
    }

    private static function integer(int $value): string
    {
        if ($value > StrictJson::MAX_SAFE_INTEGER || $value < -StrictJson::MAX_SAFE_INTEGER) {
            throw new JcsException('integer outside the exactly representable range');
        }

        return (string) $value;
    }

    /** ECMAScript Number::toString layout (RFC 8785 §3.2.2.3) over the shortest round-trip digits. */
    private static function number(float $value): string
    {
        if (! is_finite($value)) {
            throw new JcsException('number is not finite');
        }
        if ($value === 0.0) {
            return '0';
        }
        $sign = $value < 0 ? '-' : '';
        if (preg_match('/\A(\d+)(?:\.(\d+))?(?:E([+-]\d+))?\z/', var_export(abs($value), true), $match) !== 1) {
            throw new JcsException('unexpected float representation');
        }
        $all = $match[1].($match[2] ?? '');
        $significant = ltrim($all, '0');
        // Position of the decimal point relative to the first significant digit.
        $point = strlen($match[1]) + (int) ($match[3] ?? 0) - (strlen($all) - strlen($significant));
        $digits = rtrim($significant, '0');
        $count = strlen($digits);

        if ($count <= $point && $point <= 21) {
            return $sign.$digits.str_repeat('0', $point - $count);
        }
        if ($point > 0 && $point <= 21) {
            return $sign.substr($digits, 0, $point).'.'.substr($digits, $point);
        }
        if ($point > -6 && $point <= 0) {
            return $sign.'0.'.str_repeat('0', -$point).$digits;
        }
        $exponent = $point - 1;

        return $sign.($count === 1 ? $digits : $digits[0].'.'.substr($digits, 1)).'e'.($exponent < 0 ? '-' : '+').abs($exponent);
    }
}
