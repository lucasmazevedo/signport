<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Accounts;

use SensitiveParameter;

/** The rules for what a user may type as a name, an address and a password. */
final class Credentials
{
    public const int MIN_PASSWORD_CHARACTERS = 12;

    public const int MAX_PASSWORD_BYTES = 1024;

    public static function name(string $value): string
    {
        $name = trim($value);
        if (preg_match('//u', $name) !== 1 || mb_strlen($name) < 1 || mb_strlen($name) > 120 || preg_match('/[\x00-\x1f\x7f]/', $name) === 1) {
            throw new AccountInvalid(['name' => 'Informe um nome com até 120 caracteres.']);
        }

        return $name;
    }

    public static function email(string $value): string
    {
        $email = trim($value);
        if (strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false || preg_match('/[\x00-\x20\x7f]/', $email) === 1) {
            throw new AccountInvalid(['email' => 'Informe um e-mail válido.']);
        }

        return $email;
    }

    public static function password(#[SensitiveParameter] string $password, ?string $email = null): void
    {
        if (preg_match('//u', $password) !== 1 || str_contains($password, "\0")
            || mb_strlen($password) < self::MIN_PASSWORD_CHARACTERS || strlen($password) > self::MAX_PASSWORD_BYTES) {
            throw new AccountInvalid(['password' => 'Use uma senha com pelo menos 12 caracteres.']);
        }
        if ($email !== null && mb_strtolower($password) === mb_strtolower($email)) {
            throw new AccountInvalid(['password' => 'A senha não pode ser igual ao e-mail.']);
        }
    }
}
