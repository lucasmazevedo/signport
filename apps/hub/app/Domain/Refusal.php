<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain;

enum Refusal: string
{
    case NotFound = 'not_found';
    case Conflict = 'conflict';
    case Unavailable = 'unavailable';
    case Forbidden = 'forbidden';
    case IdempotencyConflict = 'idempotency_conflict';
}
