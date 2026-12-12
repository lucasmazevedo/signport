<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Every state-changing session request carries the session's token, in X-XSRF-TOKEN or in the `_token` field; a
 * missing or different one is 403, never 419 (C-03). No origin header replaces the token.
 */
final class RequireCsrfToken
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->isMethodSafe()) {
            $sent = $request->headers->get('X-XSRF-TOKEN') ?? $request->request->all()['_token'] ?? null;
            $token = $request->session()->token();
            if (! is_string($sent) || ! is_string($token) || $token === '' || ! hash_equals($token, $sent)) {
                throw new AccessDeniedHttpException;
            }
        }

        return $next($request);
    }
}
