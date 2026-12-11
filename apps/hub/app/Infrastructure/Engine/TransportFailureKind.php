<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

/** The error taxonomy of plan §16.3. */
enum TransportFailureKind: string
{
    case BudgetExhausted = 'budget_exhausted';
    case ConnectTimeout = 'connect_timeout';
    case TotalTimeout = 'total_timeout';
    case ConnectFailed = 'connect_failed';
    case Tls = 'tls';
    case Truncated = 'truncated';
    case Reset = 'reset';
    case SizeExceeded = 'size_exceeded';
    case ContentEncoding = 'content_encoding';
    case RequestTooLarge = 'request_too_large';
    case Refused = 'refused';
    case Other = 'other';

    /** True only when the request provably never left this process; everything else leaves the remote outcome unknown. */
    public function neverSent(): bool
    {
        return $this === self::BudgetExhausted || $this === self::RequestTooLarge || $this === self::Refused;
    }
}
