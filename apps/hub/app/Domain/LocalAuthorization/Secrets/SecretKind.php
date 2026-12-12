<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization\Secrets;

/** The two secret keyrings of issuance idempotency (plan §15.1). File names match restore recovery. */
enum SecretKind: string
{
    case Sealing = 'sealing';
    case Hmac = 'hmac';

    public function table(): string
    {
        return $this === self::Sealing ? 'response_sealing_keys' : 'idempotency_hmac_keys';
    }

    /** The status a key takes when another replaces it: it only reads from then on. */
    public function superseded(): string
    {
        return $this === self::Sealing ? 'decrypt_only' : 'lookup_only';
    }

    public function directorySetting(): string
    {
        return $this === self::Sealing ? 'response_sealing_keyring_dir' : 'idempotency_hmac_keyring_dir';
    }
}
