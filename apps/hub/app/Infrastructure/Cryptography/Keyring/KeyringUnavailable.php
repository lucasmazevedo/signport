<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Keyring;

use RuntimeException;

/** Key trust cannot be established now. Every decision that needs it refuses (503); nothing is guessed. */
final class KeyringUnavailable extends RuntimeException {}
