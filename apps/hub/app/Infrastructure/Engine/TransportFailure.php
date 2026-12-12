<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use RuntimeException;

/**
 * A request that produced no usable HTTP response. The message names the class of failure only: never the URL, a
 * header, the token or any body. A failure never proves that the Engine did not execute the operation unless
 * `kind->neverSent()`; the caller decides what that means for its operation (A4b for state-changing ones).
 */
final class TransportFailure extends RuntimeException
{
    public function __construct(public readonly TransportFailureKind $kind, public readonly ?int $curlErrno = null)
    {
        parent::__construct('Engine transport failure: '.$kind->value);
    }
}
