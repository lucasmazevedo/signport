<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\DomainRefused;
use Illuminate\Contracts\Encryption\Encrypter;
use SensitiveParameter;

/**
 * Keyed operations of the public API, each under its own key derived from the application key: content identity of an
 * idempotent request, and the intended signer's address (compared by HMAC, kept only sealed). Changing the application
 * key makes earlier addresses unreadable and unmatchable.
 */
final readonly class InstallationSecrets
{
    public function __construct(private Encrypter $encrypter) {}

    /** @return string 64 hex characters */
    public function hmac(string $purpose, #[SensitiveParameter] string $value): string
    {
        $key = config('app.key');
        if (! is_string($key) || strlen($key) < 16) {
            throw DomainRefused::unavailable('the application key is not set');
        }

        return hash_hmac('sha256', $value, hash_hkdf('sha256', $key, 32, "signport/$purpose/v1"));
    }

    public function seal(#[SensitiveParameter] string $value): string
    {
        return $this->encrypter->encrypt($value, false);
    }

    public function open(string $sealed): string
    {
        $value = $this->encrypter->decrypt($sealed, false);

        return is_string($value) ? $value : throw DomainRefused::unavailable('a sealed value is not readable');
    }
}
