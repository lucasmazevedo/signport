<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Console;

use App\Domain\DomainRefused;
use App\Domain\PublicApi\SigningRequests;
use App\Domain\Refusal;
use App\Http\Middleware\RequireDeveloperAccess;
use App\Http\Surfaces;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/** The signing requests of the developer's workspace: list, detail with its timeline, and cancellation. */
final readonly class SigningRequestsController
{
    public function __construct(private SigningRequests $requests, private Surfaces $surfaces) {}

    public function index(Request $request): Response
    {
        return Inertia::render('console/requests/index', ['requests' => $this->requests->listForConsole(RequireDeveloperAccess::context($request)->tenantId)]);
    }

    public function show(Request $request, string $signingRequest): Response
    {
        $found = $this->requests->findForConsole(RequireDeveloperAccess::context($request)->tenantId, $signingRequest)
            ?? throw new NotFoundHttpException;

        return Inertia::render('console/requests/show', ['request' => $found]);
    }

    public function cancel(Request $request, string $signingRequest): RedirectResponse
    {
        $back = redirect($this->surfaces->consolePrefix().'/requests/'.$signingRequest, 303);
        try {
            $this->requests->cancelFromConsole(RequireDeveloperAccess::context($request), $signingRequest);
        } catch (DomainRefused $refused) {
            if ($refused->refusal !== Refusal::Conflict) {
                throw new NotFoundHttpException;
            }

            return $back->with('status', 'Esta solicitação não pode mais ser cancelada.');
        }

        return $back->with('status', 'Solicitação cancelada.');
    }
}
