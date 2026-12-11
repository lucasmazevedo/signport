<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation\Keys;

/** Plan §14.1. */
enum KeyStatus: string
{
    case Pending = 'pending';
    case Active = 'active';
    case VerifyOnly = 'verify_only';
    case Retired = 'retired';
    case Revoked = 'revoked';

    /** The private key file belongs on disk only in these states; elsewhere it is a leftover, never loaded. */
    public function mayHoldPrivateKey(): bool
    {
        return $this === self::Pending || $this === self::Active;
    }

    public function isTerminal(): bool
    {
        return $this === self::Retired || $this === self::Revoked;
    }
}
