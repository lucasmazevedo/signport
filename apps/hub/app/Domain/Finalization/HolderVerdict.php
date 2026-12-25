<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

enum HolderVerdict: string
{
    /** The expected holder was compared with the certificate the signature is bound to, and matched. */
    case Satisfied = 'satisfied';

    /** Development and testing only: no holder check exists, and the result says so. Never an operational answer. */
    case SandboxNotEnforced = 'sandbox_not_enforced';

    /** The policy applies and its evidence is absent. Publication does not proceed. */
    case Missing = 'missing';

    /** The certificate is not the expected holder's. The attempt ends. */
    case Mismatch = 'mismatch';
}
