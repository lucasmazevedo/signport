<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Jcs\JcsException;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use Tests\Support\Synthetic;

it('reproduces the canonical JCS vectors', function (): void {
    $cases = Synthetic::vectors('jcs.vectors.json')->get('cases');
    expect($cases)->toHaveCount(4);
    foreach ($cases as $case) {
        $canonical = Jcs::canonicalizeText($case->get('input_json'));
        expect($canonical)->toBe($case->get('canonical'))->and(hash('sha256', $canonical))->toBe($case->get('canonical_utf8_sha256'));
    }
});

it('serializes the RFC 8785 appendix B numbers', function (): void {
    $samples = json_decode((string) file_get_contents(__DIR__.'/../Fixtures/jcs/rfc8785-appendix-b.json'), true, 512, JSON_THROW_ON_ERROR);
    expect($samples)->toHaveCount(26);
    foreach ($samples as $sample) {
        $double = unpack('E', (string) hex2bin($sample['hex']))[1];
        if ($sample['expected'] === null) {
            expect(fn () => Jcs::canonicalize($double))->toThrow(JcsException::class, 'number is not finite');
        } else {
            expect(Jcs::canonicalize($double))->toBe($sample['expected']);
        }
    }
});

it('matches the 134 documents the research prototype got wrong', function (): void {
    $lines = file(__DIR__.'/../Fixtures/jcs/regression-134.jsonl', FILE_IGNORE_NEW_LINES);
    expect($lines)->toHaveCount(134);
    foreach ($lines as $line) {
        $case = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
        expect(Jcs::canonicalizeText($case['text']))->toBe($case['canonical']);
    }
});

it('keeps null members, numeric names and empty containers distinct', function (): void {
    expect(Jcs::canonicalizeText('{"b":null,"0":0,"":null,"10":{},"2":[]}'))->toBe('{"":null,"0":0,"10":{},"2":[],"b":null}');
});

it('orders names by UTF-16 code units, not code points', function (): void {
    // U+1F600 is the surrogate pair D83D DE00, which sorts before U+FB33.
    expect(Jcs::canonicalizeText("{\"\u{FB33}\":1,\"\u{1F600}\":2}"))->toBe("{\"\u{1F600}\":2,\"\u{FB33}\":1}");
});

it('escapes only what RFC 8785 requires', function (): void {
    $value = "\x00\x01\x08\t\n\x0B\x0C\r\x1F\"\\/\x7F\u{2028}é";
    expect(Jcs::canonicalize($value))->toBe('"\u0000\u0001\b\t\n\u000b\f\r\u001f\"\\\\/'."\x7F\u{2028}é\"");
});

it('writes equal numbers identically', function (): void {
    expect(Jcs::canonicalizeText('[1,1.0,1e0,-0,-0.0,1E21,1e20,0.000001,1e-7,"1"]'))
        ->toBe('[1,1,1,0,0,1e+21,100000000000000000000,0.000001,1e-7,"1"]');
});

it('refuses what it cannot represent faithfully', function (mixed $value): void {
    expect(fn () => Jcs::canonicalize($value))->toThrow(JcsException::class);
})->with([
    'associative array' => [['a' => 1]], 'sparse list' => [[1 => 'a']], 'nested map' => [[[2 => 1]]],
    'stdClass' => [new stdClass], 'NaN' => [NAN], 'infinity' => [INF], 'unsafe integer' => [PHP_INT_MAX],
    'negative unsafe integer' => [PHP_INT_MIN], 'invalid UTF-8' => ["\xC0"],
    'invalid UTF-8 name' => [JsonObject::fromMap(["\xFF" => 1])],
]);

it('inherits the strict parser for text input', function (): void {
    expect(fn () => Jcs::canonicalizeText('{"a":1,"a":2}'))->toThrow(StrictJsonException::class)
        ->and(fn () => Jcs::canonicalizeText('"\ud800"'))->toThrow(StrictJsonException::class)
        ->and(fn () => Jcs::canonicalizeText('[1]', 2))->toThrow(StrictJsonException::class);
});

it('refuses to run when serialize_precision would change numbers', function (): void {
    $previous = (string) ini_set('serialize_precision', '17');
    try {
        expect(fn () => Jcs::canonicalize(0.1))->toThrow(JcsException::class);
    } finally {
        ini_set('serialize_precision', $previous);
    }
    expect(Jcs::canonicalize(0.1))->toBe('0.1');
});
