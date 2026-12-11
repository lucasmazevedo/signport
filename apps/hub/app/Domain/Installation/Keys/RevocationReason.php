<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation\Keys;

enum RevocationReason: string
{
    case Operator = 'operator';
    case Compromise = 'compromise';
    case Quarantine = 'quarantine';
    /** The tombstone was unreadable; its own reason is lost. */
    case Unreadable = 'unreadable_tombstone';
}
