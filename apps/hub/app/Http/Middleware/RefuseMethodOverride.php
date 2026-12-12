<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** The method on the wire is the method of the request: no `_method` field and no override header. */
final class RefuseMethodOverride
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        if ($request->headers->has('X-HTTP-Method-Override') || array_key_exists('_method', $request->request->all())
            || array_key_exists('_method', $request->query->all())) {
            throw new UnprocessableEntityHttpException('method override');
        }

        return $next($request);
    }
}
