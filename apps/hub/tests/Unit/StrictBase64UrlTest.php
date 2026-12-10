<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Base64\StrictBase64Url;

it('round-trips every length', function (): void {
    foreach (range(0, 70) as $length) {
        $bytes = $length === 0 ? '' : random_bytes($length);
        $text = StrictBase64Url::encode($bytes);
        expect($text)->toMatch('/\A[A-Za-z0-9_-]*\z/')->and(StrictBase64Url::decode($text))->toBe($bytes);
    }
    expect(StrictBase64Url::encode("\xFB\xEF\xFF"))->toBe('--__');
});

it('has exactly one accepted spelling', function (string $text): void {
    expect(fn () => StrictBase64Url::decode($text))->toThrow(InvalidArgumentException::class);
})->with([
    'padding' => 'AA==', 'single padding' => 'AAA=', 'standard plus' => 'AA+A', 'standard slash' => 'AA/A',
    'space' => 'AA A', 'trailing newline' => "AAAA\n", 'NUL' => "AAA\0", 'impossible length' => 'AAAAA',
    'unused bits, one byte' => 'AB', 'unused bits, two bytes' => 'AAB', 'non ASCII' => 'AAé',
]);
