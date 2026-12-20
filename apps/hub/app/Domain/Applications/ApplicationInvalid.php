<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use RuntimeException;

/** Input the person can correct, as fixed texts keyed by field. It never repeats what was sent. */
final class ApplicationInvalid extends RuntimeException
{
    /** @param array<string, string> $errors */
    public function __construct(public readonly array $errors)
    {
        parent::__construct('application input is not valid');
    }
}
