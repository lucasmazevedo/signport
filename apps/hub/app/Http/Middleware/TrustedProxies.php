<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Believes X-Forwarded-For from the listed proxies, and no other forwarding header from anyone (plan §13.1). */
final class TrustedProxies
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $listed = array_filter(array_map(trim(...), explode(',', config()->string('signport.trusted_proxies'))));
        // Symfony gives some entries ("REMOTE_ADDR", "PRIVATE_SUBNETS") a meaning of their own; only addresses count.
        $addresses = array_filter($listed, fn (string $entry): bool => filter_var(explode('/', $entry)[0], FILTER_VALIDATE_IP) !== false);
        Request::setTrustedProxies(array_values($addresses), Request::HEADER_X_FORWARDED_FOR);

        return $next($request);
    }
}
