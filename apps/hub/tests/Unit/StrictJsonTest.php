<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;

function refusal(string $json, ?JsonProfile $profile = null): ?string
{
    try {
        StrictJson::decode($json, $profile ?? JsonProfile::generic(1 << 16));

        return null;
    } catch (StrictJsonException $e) {
        return $e->error->name;
    }
}

it('refuses', function (string $json, string $error): void {
    expect(refusal($json))->toBe($error);
})->with([
    'duplicate member' => ['{"a":1,"a":2}', 'DuplicateMember'],
    'duplicate after unescaping' => ['{"a":1,"\u0061":2}', 'DuplicateMember'],
    'duplicate escaped solidus' => ['{"a/":1,"a\/":2}', 'DuplicateMember'],
    'duplicate numeric name' => ['{"1":1,"1":2}', 'DuplicateMember'],
    'nested duplicate' => ['[{"x":{"k":1,"k":1}}]', 'DuplicateMember'],
    'lone high surrogate' => ['"\ud800"', 'Surrogate'],
    'lone low surrogate' => ['"\udc00"', 'Surrogate'],
    'two high surrogates' => ['"\ud800\ud800"', 'Surrogate'],
    'high then ordinary escape' => ['"\ud800\u0061"', 'Surrogate'],
    'surrogate in name' => ['{"\ud800":1}', 'Surrogate'],
    'BOM' => ["\xEF\xBB\xBF{}", 'ByteOrderMark'],
    'overlong UTF-8' => ["\"\xC0\xAF\"", 'Encoding'],
    'encoded surrogate' => ["\"\xED\xA0\x80\"", 'Encoding'],
    'truncated UTF-8' => ["\"\xE2\x82\"", 'Encoding'],
    'raw control character' => ["\"a\nb\"", 'ControlCharacter'],
    'raw NUL' => ["\"\x00\"", 'ControlCharacter'],
    'overflow' => ['1e400', 'NonFinite'],
    'negative overflow' => ['-1e400', 'NonFinite'],
    'leading zero' => ['01', 'Syntax'],
    'leading plus' => ['+1', 'Syntax'],
    'bare fraction' => ['.5', 'Syntax'],
    'dangling point' => ['1.', 'Syntax'],
    'NaN' => ['NaN', 'Syntax'],
    'trailing comma object' => ['{"a":1,}', 'Syntax'],
    'trailing comma array' => ['[1,]', 'Syntax'],
    'trailing data' => ['{} {}', 'Syntax'],
    'trailing NUL' => ["{}\x00", 'Syntax'],
    'non JSON whitespace' => ["\x0C{}", 'Syntax'],
    'comment' => ['{}//x', 'Syntax'],
    'unquoted name' => ['{a:1}', 'Syntax'],
    'single quotes' => ["'a'", 'Syntax'],
    'unknown escape' => ['"\x41"', 'Syntax'],
    'short unicode escape' => ['"\u12"', 'Syntax'],
    'signed unicode escape' => ['"\u-123"', 'Syntax'],
    'unterminated string' => ['"abc', 'Syntax'],
    'unterminated escape' => ['"abc\\', 'Syntax'],
    'unterminated object' => ['{"a":1', 'Syntax'],
    'empty' => ['', 'Syntax'],
    'wrong case literal' => ['True', 'Syntax'],
]);

it('keeps JSON types and member identities', function (): void {
    $value = StrictJson::decode('{"1":[],"":{},"__proto__":null,"a\u0000":"\ud83d\ude00","01":1.0,"i":-0,"n":1e3}', JsonProfile::generic(200));

    expect($value)->toBeInstanceOf(JsonObject::class)
        ->and(array_column($value->members(), 0))->toBe(['1', '', '__proto__', "a\0", '01', 'i', 'n'])
        ->and($value->get('1'))->toBe([])
        ->and($value->get(''))->toBeInstanceOf(JsonObject::class)
        ->and($value->has('__proto__'))->toBeTrue()
        ->and($value->get('__proto__'))->toBeNull()
        ->and($value->has('absent'))->toBeFalse()
        ->and($value->get("a\0"))->toBe('😀')
        ->and($value->get('01'))->toBe(1.0)
        ->and($value->get('i'))->toBe(0)
        ->and($value->get('n'))->toBe(1000.0);
});

it('admits only plain safe integers in the authorization profile', function (string $number, bool $accepted): void {
    expect(refusal('['.$number.']', JsonProfile::authorization()))->toBe($accepted ? null : 'NotAPlainInteger');
})->with([
    ['0', true], ['-0', true], ['9007199254740991', true], ['-9007199254740991', true],
    ['9007199254740992', false], ['-9007199254740992', false], ['9007199254740993', false], ['18446744073709551616', false],
    ['1.0', false], ['1e3', false], ['1E0', false], ['1735689600.00000001', false], ['0.5', false],
]);

it('keeps unsafe integers as doubles outside the integer profile', function (): void {
    expect(StrictJson::decode('9007199254740993', JsonProfile::generic(64)))->toBe(9007199254740992.0)
        ->and(StrictJson::decode('9007199254740991', JsonProfile::generic(64)))->toBe(9007199254740991);
});

it('bounds depth and size exactly', function (): void {
    $nested = fn (int $n): string => str_repeat('[', $n).str_repeat(']', $n);
    $objects = fn (int $n): string => str_repeat('{"a":', $n).'1'.str_repeat('}', $n);
    $authorization = JsonProfile::authorization();

    expect(refusal($nested(63), $authorization))->toBeNull()
        ->and(refusal($nested(64), $authorization))->toBeNull()
        ->and(refusal($nested(65), $authorization))->toBe('TooDeep')
        ->and(refusal($objects(64), $authorization))->toBeNull()
        ->and(refusal($objects(65), $authorization))->toBe('TooDeep')
        ->and(refusal(str_repeat('[', 6000), $authorization))->toBe('TooDeep')
        ->and(refusal('"'.str_repeat('a', 6142).'"', $authorization))->toBeNull()
        ->and(refusal('"'.str_repeat('a', 6143).'"', $authorization))->toBe('TooLarge');
});

it('refuses unusable limits and duplicate members built by hand', function (): void {
    expect(fn () => JsonProfile::generic(0))->toThrow(InvalidArgumentException::class)
        ->and(fn () => JsonProfile::generic(10, 0))->toThrow(InvalidArgumentException::class)
        ->and(fn () => JsonProfile::generic(10, 513))->toThrow(InvalidArgumentException::class)
        ->and(fn () => JsonObject::fromMembers([['a', 1], ['a', 2]]))->toThrow(InvalidArgumentException::class);
});

it('never echoes the input in its message', function (): void {
    try {
        StrictJson::decode('{"secret-value":1,"secret-value":2}', JsonProfile::authorization());
    } catch (StrictJsonException $e) {
        expect($e->getMessage())->not->toContain('secret')->toStartWith('duplicate member name at byte ');

        return;
    }
    throw new LogicException('not refused');
});
