<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Audit;

enum ActorType: string
{
    case Operator = 'operator';
    case System = 'system';
    case User = 'user';
    /** The holder of a single-use token: no session, no account. */
    case Capability = 'capability';
    /** An integration credential acting for its application (MVP-3). */
    case Application = 'application';
}
