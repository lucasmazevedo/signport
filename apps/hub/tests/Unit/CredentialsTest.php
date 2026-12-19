<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountInvalid;
use App\Domain\Accounts\Credentials;

// The domain checks do not rely on the controller's own limits.

it('accepts a password of 12 characters up to 1024 bytes', function (): void {
    Credentials::password(str_repeat('x', 12));
    Credentials::password(str_repeat('y', 1024));
    expect(true)->toBeTrue();
});

it('refuses a short, an oversized, a NUL-bearing, a non-UTF-8 and an e-mail-equal password', function (string $password, ?string $email): void {
    expect(fn () => Credentials::password($password, $email))->toThrow(AccountInvalid::class);
})->with([
    'short' => [str_repeat('x', 11), null],
    'oversized' => [str_repeat('y', 1025), null],
    'NUL' => ["valid password\0 here", null],
    'not UTF-8' => ["valid password \xff\xfe here", null],
    'the e-mail' => ['Person@Example.Test', 'person@example.test'],
]);

it('counts characters for the minimum and bytes for the maximum', function (): void {
    Credentials::password(str_repeat('é', 12)); // 12 characters, 24 bytes
    Credentials::password(str_repeat('é', 512)); // 1024 bytes
    expect(fn () => Credentials::password(str_repeat('é', 513)))->toThrow(AccountInvalid::class);
});
