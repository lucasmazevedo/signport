<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Installation\InstallationIdentity;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/** The installation answers only under its configured origin; any other Host is an unknown resource (plan §13.1). */
final readonly class RequireIssuerHost
{
    public function __construct(private InstallationIdentity $identity) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $host = $this->identity->configured()->host();

        if (strtolower((string) $request->headers->get('Host')) !== $host) {
            throw new NotFoundHttpException;
        }

        return $next($request);
    }
}
