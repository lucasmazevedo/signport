<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Accounts;

use RuntimeException;

/** Input the user can correct. The messages are fixed texts keyed by field; they never repeat what was sent. */
final class AccountInvalid extends RuntimeException
{
    /** @param array<string, string> $errors */
    public function __construct(public readonly array $errors)
    {
        parent::__construct('account input is not valid');
    }
}
