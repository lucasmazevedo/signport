<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Http\Surfaces;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * The public API answers only on its own host (the issuer's, in the single-domain profile). Any other Host, a port
 * included, is an unknown resource. It is the only guard of the API surface: no session starts and no cookie is read.
 */
final readonly class RequireApiHost
{
    public const string ATTRIBUTE = 'signport.api';

    public function __construct(private Surfaces $surfaces) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        if (strtolower((string) $request->headers->get('Host')) !== $this->surfaces->apiHost()) {
            throw new NotFoundHttpException;
        }
        $request->attributes->set(self::ATTRIBUTE, true);

        return $next($request);
    }

    public static function applies(Request $request): bool
    {
        return $request->attributes->get(self::ATTRIBUTE) === true;
    }
}
