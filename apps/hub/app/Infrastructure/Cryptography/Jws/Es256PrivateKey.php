<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use InvalidArgumentException;
use LogicException;
use RuntimeException;
use SensitiveParameter;

/** A P-256 signing key held in memory. Storage and lifecycle belong to the keyring. */
final readonly class Es256PrivateKey
{
    private function __construct(public string $kid, #[SensitiveParameter] private string $pem, public Es256PublicKey $publicKey) {}

    public static function generate(string $kid): self
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false || ! openssl_pkey_export($key, $pem) || ! is_string($pem)) {
            throw new RuntimeException('cannot generate a P-256 key');
        }

        return self::fromPem($pem, $kid);
    }

    public static function fromPem(#[SensitiveParameter] string $pem, string $kid, #[SensitiveParameter] ?string $passphrase = null): self
    {
        $key = openssl_pkey_get_private($pem, $passphrase);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if ($key === false || $details === false || $details['type'] !== OPENSSL_KEYTYPE_EC || ! is_string($details['key'])
            || ! openssl_pkey_export($key, $plain) || ! is_string($plain)) {
            throw new InvalidArgumentException('not a P-256 private key');
        }

        return new self($kid, $plain, Es256PublicKey::fromPem($details['key'], $kid));
    }

    /** With a passphrase, the PEM is encrypted under it (AES-256). */
    public function pem(#[SensitiveParameter] ?string $passphrase = null): string
    {
        if ($passphrase === null) {
            return $this->pem;
        }
        if (! openssl_pkey_export($this->pem, $encrypted, $passphrase, ['encrypt_key' => true, 'encrypt_key_cipher' => OPENSSL_CIPHER_AES_256_CBC])
            || ! is_string($encrypted)) {
            throw new RuntimeException('cannot encrypt the private key');
        }

        return $encrypted;
    }

    /** @return array<string, string> never exposes key material in dumps */
    public function __debugInfo(): array
    {
        return ['kid' => $this->kid, 'pem' => '[redacted]'];
    }

    /** @return array<mixed> */
    public function __serialize(): array
    {
        throw new LogicException('signing keys are never serialized');
    }
}
