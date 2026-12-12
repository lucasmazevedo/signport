<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

/** How one run of the create dispatch protocol (plan §15.3) ended. Only Bound makes the attempt eligible. */
enum CreateEnd: string
{
    /** Tx2, eligible binding: the preparation is bound and the attempt awaits consent. */
    case Bound = 'bound';

    /** The preparation id was recorded for cleanup only (cleanup-only or historical binding); the attempt is unchanged. */
    case CleanupOnly = 'cleanup_only';

    /** The same preparation was already bound; nothing changed. */
    case AlreadyBound = 'already_bound';

    /** A definitive refusal with nothing earlier uncertain: the attempt failed (or, if cancelled, stays so). */
    case Refused = 'refused';

    /** The attempt needs reconciliation (conflict, refusal after uncertainty, a second preparation). */
    case ReconciliationRequired = 'reconciliation_required';

    /** The horizon was reached while unresolved: the reservation is unresolved and the attempt expired. */
    case Expired = 'expired';

    /** The sends of this run are used up while still uncertain: the reservation stays for a later run. */
    case Unresolved = 'unresolved';

    /** Nothing was dispatched: not eligible now, the mode refuses, or another dispatch is pending. */
    case NotDispatched = 'not_dispatched';

    /** The recheck before the send refused it: the dispatch was reclassified or the attempt changed. */
    case Superseded = 'superseded';

    /** An incident stops the dispatch; the attempt is not made eligible. */
    case Incident = 'incident';
}
