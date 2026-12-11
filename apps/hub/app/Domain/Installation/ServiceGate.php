<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

/** Whether the installation as a whole may run authorization actions now (plan §7.1, service gate). */
interface ServiceGate
{
    /** Null only when it may. */
    public function refusalReason(): ?string;
}
