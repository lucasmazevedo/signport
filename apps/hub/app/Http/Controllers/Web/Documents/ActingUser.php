<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Documents;

use App\Domain\Accounts\Workspaces;
use App\Domain\DomainRefused;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\RequireWebUser;
use Illuminate\Http\Request;

/**
 * The signed-in person as an actor of their personal workspace. The tenant comes from the server's own record of the
 * signed-in user, never from the request; a person without a workspace has no documents and gets "not found".
 */
final readonly class ActingUser
{
    public function __construct(private Workspaces $workspaces) {}

    public function of(Request $request): Actor
    {
        $userId = RequireWebUser::profile($request)['id'];
        $workspace = $this->workspaces->personalOf($userId) ?? throw DomainRefused::notFound();

        return new Actor($workspace['id'], $userId);
    }
}
