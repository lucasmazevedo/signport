<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use RuntimeException;

/** The Hub built something its own profile refuses: a server fault, never a client error. */
final class JwsIssuanceFailed extends RuntimeException
{
    public function __construct(public readonly JwsRejection $reason)
    {
        parent::__construct('issuance outside the authorization profile: '.$reason->value);
    }
}
