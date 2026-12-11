<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Infrastructure\Files\FileProblem;
use Closure;

/**
 * The global integrity gate joins in A7a. Keyring metadata is checked by each decision under the F0 fence, where
 * the answer cannot go stale.
 */
final readonly class InstallationGate implements ServiceGate
{
    /** @param Closure(): RecoveryJournal $journal */
    public function __construct(private InstallationIdentity $identity, private Closure $journal) {}

    public function refusalReason(): ?string
    {
        try {
            $installation = $this->identity->current();

            return $installation->serviceState !== ServiceState::Serving
                ? 'the installation is recovering'
                : ($this->journal)()->contradiction($installation);
        } catch (IdentityUnavailable|FileProblem $problem) {
            return $problem->getMessage();
        }
    }
}
