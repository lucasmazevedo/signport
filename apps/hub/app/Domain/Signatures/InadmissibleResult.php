<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use RuntimeException;

/** Why a result was not admitted, for the audit only: the caller learns that it was not. */
final class InadmissibleResult extends RuntimeException
{
    public function __construct(public readonly string $reason, public readonly string $requestId)
    {
        parent::__construct('inadmissible result');
    }
}
