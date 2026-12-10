<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Sealing;

use Closure;
use SensitiveParameter;

/**
 * Sealed issuance response, format version 1 (plan §15.1):
 *
 *   0x01 || sealing_key_id (16) || nonce (24) || XChaCha20-Poly1305-IETF ciphertext and tag
 *
 * The nonce is always fresh random bytes; no caller can supply one. Opening proves authenticity and context only:
 * the meaning of the plaintext is revalidated by the replay path (A5).
 */
final class ResponseSealer
{
    private const string VERSION = "\x01";

    private const int HEADER = 1 + 16 + 24;

    public function seal(#[SensitiveParameter] string $plaintext, SealingContext $context, SealingKey $key): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

        return self::VERSION.Uuid::toBytes($key->id).$nonce
            .sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $context->aad($key->id), $nonce, $key->bytes());
    }

    /**
     * @param  Closure(string): ?SealingKey  $findKey  by canonical UUID
     *
     * @throws SealingFailure
     */
    public function open(string $envelope, SealingContext $context, Closure $findKey): string
    {
        if (strlen($envelope) < self::HEADER + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES || $envelope[0] !== self::VERSION) {
            throw new SealingFailure;
        }
        $hex = bin2hex(substr($envelope, 1, 16));
        $id = substr($hex, 0, 8).'-'.substr($hex, 8, 4).'-'.substr($hex, 12, 4).'-'.substr($hex, 16, 4).'-'.substr($hex, 20);
        // The identifier comes from the stored bytes: it must be a UUID before any resolver sees it.
        if (! Uuid::isCanonical($id)) {
            throw new SealingFailure;
        }
        $key = $findKey($id);
        if ($key === null || $key->id !== $id) {
            throw new SealingFailure;
        }
        $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($envelope, self::HEADER), $context->aad($id), substr($envelope, 17, 24), $key->bytes(),
        );
        if ($plaintext === false) {
            throw new SealingFailure;
        }

        return $plaintext;
    }
}
