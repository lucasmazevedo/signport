<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Sealing;

use InvalidArgumentException;
use LogicException;
use SensitiveParameter;

/** One response-sealing key (plan §15.1). Files, rotation and destruction belong to the keyring (A2a, A5). */
final readonly class SealingKey
{
    public function __construct(public string $id, #[SensitiveParameter] private string $bytes)
    {
        Uuid::toBytes($id);
        if (strlen($bytes) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new InvalidArgumentException('a sealing key is 32 bytes');
        }
    }

    public function bytes(): string
    {
        return $this->bytes;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['id' => $this->id, 'bytes' => '[redacted]'];
    }

    /** @return array<mixed> */
    public function __serialize(): array
    {
        throw new LogicException('sealing keys are never serialized');
    }
}
