<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use RuntimeException;

final class JwsRejected extends RuntimeException
{
    public function __construct(public readonly JwsRejection $reason)
    {
        parent::__construct('authorization refused: '.$reason->value);
    }
}
