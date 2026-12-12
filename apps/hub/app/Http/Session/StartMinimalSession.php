<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Session;

use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession;

/** No previous URL in the session: it would keep attempt identifiers server-side (plan §18.2.1). Nothing redirects. */
final class StartMinimalSession extends StartSession
{
    /**
     * @param  Request  $request
     * @param  Session  $session
     */
    protected function storeCurrentUrl($request, $session): void {}
}
