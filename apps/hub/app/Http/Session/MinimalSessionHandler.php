<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Session;

use Illuminate\Session\DatabaseSessionHandler;

/** A session row holds its id, its payload and its last activity: no address and no user agent (plan §18.2.1). */
final class MinimalSessionHandler extends DatabaseSessionHandler
{
    /** @param array<string, mixed> $payload */
    protected function addRequestInformation(&$payload): static
    {
        return $this;
    }

    /** @param array<string, mixed> $payload */
    protected function addUserInformation(&$payload): static
    {
        return $this;
    }
}
