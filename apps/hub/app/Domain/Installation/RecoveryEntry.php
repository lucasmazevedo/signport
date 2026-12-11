<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

/** One journal entry. "detail" is the declared restore source of an opening and the name of a completed step. */
final readonly class RecoveryEntry
{
    public function __construct(
        public RecoveryEvent $event,
        public string $recoveryId,
        public int $restoreEpoch,
        public string $detail,
    ) {}
}
