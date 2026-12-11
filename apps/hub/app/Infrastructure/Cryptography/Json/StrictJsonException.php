<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Json;

use RuntimeException;

/** The message names the rule and the byte offset only; input is never echoed. */
final class StrictJsonException extends RuntimeException
{
    public function __construct(public readonly StrictJsonError $error, public readonly int $offset = 0)
    {
        parent::__construct($error->value.' at byte '.$offset);
    }
}
