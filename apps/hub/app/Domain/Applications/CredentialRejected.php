<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use RuntimeException;

/** A bearer token that does not authenticate. The caller always gets the same answer; the reason is for the audit. */
final class CredentialRejected extends RuntimeException
{
    public function __construct(public readonly CredentialRefusal $reason)
    {
        parent::__construct('credential rejected');
    }
}
