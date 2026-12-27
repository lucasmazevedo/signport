<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * The Hub is served over HTTPS only: its issuer origin cannot be anything else. Behind a proxy that ends TLS the request
 * arrives over HTTP, and every URL made from it (assets, redirects) would be refused by the pages'
 * own policy. The scheme therefore comes from the configuration, never from a forwarding header (plan §13.1).
 */
final class IssuerScheme
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $issuer = config('signport.issuer_origin');
        if (is_string($issuer) && str_starts_with($issuer, 'https://')) {
            $request->server->set('HTTPS', 'on');
        }

        return $next($request);
    }
}
