<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use InvalidArgumentException;
use LogicException;
use SensitiveParameter;

/** A P-256 signing key held in memory. Storage and lifecycle belong to the keyring (A2a). */
final readonly class Es256PrivateKey
{
    private function __construct(public string $kid, private string $pem, public Es256PublicKey $publicKey) {}

    public static function fromPem(#[SensitiveParameter] string $pem, string $kid): self
    {
        $key = openssl_pkey_get_private($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_EC || ! is_string($details['key'])) {
            throw new InvalidArgumentException('not a P-256 private key');
        }

        return new self($kid, $pem, Es256PublicKey::fromPem($details['key'], $kid));
    }

    public function pem(): string
    {
        return $this->pem;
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
