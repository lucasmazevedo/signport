<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use Random\Engine\Xoshiro256StarStar;
use Random\Randomizer;

/** Deterministic seeded corpora for differential tests: the same seed always yields the same inputs. */
final class Corpus
{
    private const array ATOMS = [
        'a', 'A', '0', '1', '9', ' ', '"', '\\', '/', "\x00", "\x08", "\x0B", "\n", "\r", "\t", "\x1F", "\x7F", "\xC2\x80",
        'é', 'ß', 'Ā', "\u{2028}", "\u{2029}", "\u{FB33}", "\u{FFFF}", '€', '😀', '𝄞', "\u{10FFFF}", 'דּ', '__proto__',
    ];

    private Randomizer $random;

    public function __construct(int $seed)
    {
        $this->random = new Randomizer(new Xoshiro256StarStar($seed));
    }

    private function int(int $min, int $max): int
    {
        return $this->random->getInt($min, $max);
    }

    private function text(): string
    {
        $text = '';
        for ($i = $this->int(0, 6); $i > 0; $i--) {
            $text .= self::ATOMS[$this->int(0, count(self::ATOMS) - 1)];
        }

        return $text;
    }

    /** A finite double as a JSON number: uniform bit patterns, integers and the ECMAScript layout boundaries. */
    public function number(): string
    {
        switch ($this->int(0, 3)) {
            case 0:
                return (string) $this->int(-1000000, 1000000);
            case 1:
                return $this->int(1, 9).'.'.$this->int(0, 999999999).'e'.$this->int(-8, 23);
            default:
                do {
                    $double = unpack('E', $this->random->getBytes(8))[1];
                } while (! is_finite($double));

                return sprintf('%.17e', $double);
        }
    }

    public function document(int $depth = 0): string
    {
        $kind = $this->int(0, $depth > 3 ? 4 : 6);
        if ($kind === 0) {
            return ['null', 'true', 'false'][$this->int(0, 2)];
        }
        if ($kind <= 2) {
            return $this->number();
        }
        if ($kind <= 4) {
            return (string) json_encode($this->text(), $this->int(0, 1) === 1 ? JSON_UNESCAPED_UNICODE : 0);
        }
        $items = [];
        $names = [];
        for ($i = $this->int(0, 5); $i > 0; $i--) {
            if ($kind === 5) {
                $items[] = $this->document($depth + 1);

                continue;
            }
            $name = $this->int(0, 2) === 0 ? (string) $this->int(0, 20) : $this->text();
            if (! isset($names['k:'.$name])) {
                $names['k:'.$name] = true;
                $items[] = json_encode($name, JSON_UNESCAPED_UNICODE).':'.$this->document($depth + 1);
            }
        }

        return $kind === 5 ? '['.implode(',', $items).']' : '{'.implode(',', $items).'}';
    }

    /** A valid document with up to three byte-level or token-level damages. */
    public function mutated(string $input): string
    {
        $fragments = [
            '"', '\\', '{', '}', '[', ']', ',', ':', '.', '-', '+', 'e', '0', '1', ' ', "\x00", "\x01", "\xC0\xAF", "\xED\xA0\x80",
            "\xEF\xBB\xBF", "\xFF", '\\ud800', '\\udc00', '\\ud83d\\ude00', '\\u0061', 'null', '1e400', '9007199254740993',
            '"a":1,', 'NaN', "\f", '/*x*/',
        ];
        for ($i = $this->int(1, 3); $i > 0; $i--) {
            $at = $this->int(0, strlen($input));
            $input = substr($input, 0, $at)
                .($this->int(0, 2) === 0 ? '' : $fragments[$this->int(0, count($fragments) - 1)])
                .substr($input, $at + $this->int(0, 2));
        }

        return $input;
    }

    public function bytes(int $max): string
    {
        $length = $this->int(0, $max);

        return $length === 0 ? '' : $this->random->getBytes($length);
    }
}
