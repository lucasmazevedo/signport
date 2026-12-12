<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

/** How one run of the delete dispatch protocol ended. */
enum DeleteEnd: string
{
    case Deleted = 'deleted';

    /** Nothing to delete: no known preparation, already confirmed, or past its own Engine expiry. */
    case NotNeeded = 'not_needed';

    case NotDispatched = 'not_dispatched';

    case Superseded = 'superseded';

    /** The Engine could not cancel it (409): an incident was opened. */
    case Conflict = 'conflict';

    /** A definitive refusal, including an unknown preparation. */
    case Refused = 'refused';

    /** Attempts used up or the deadline reached; the cleanup stays wanted. */
    case Stopped = 'stopped';
}
