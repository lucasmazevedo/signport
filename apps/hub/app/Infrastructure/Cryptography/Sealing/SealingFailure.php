<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Sealing;

use RuntimeException;

/** One failure for every cause (wrong version, unknown key, authentication), so none can be probed. */
final class SealingFailure extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('sealed response cannot be opened');
    }
}
