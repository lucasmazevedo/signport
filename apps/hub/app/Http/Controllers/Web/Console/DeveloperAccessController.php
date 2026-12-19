<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Console;

use App\Domain\Applications\DeveloperAccess;
use App\Domain\DomainRefused;
use App\Http\Middleware\RequireWebUser;
use App\Http\Surfaces;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/** Switches developer access on for the signed-in administrator's own workspace. It takes no parameter. */
final readonly class DeveloperAccessController
{
    public function __construct(private DeveloperAccess $access, private Surfaces $surfaces) {}

    public function __invoke(Request $request): RedirectResponse
    {
        try {
            $changed = $this->access->activate(RequireWebUser::profile($request)['id']);
        } catch (DomainRefused) {
            throw new AccessDeniedHttpException;
        }

        return redirect($this->surfaces->consolePrefix().'/', 303)
            ->with('status', $changed ? 'Acesso de desenvolvedor ativado.' : 'O acesso de desenvolvedor já estava ativo.');
    }
}
