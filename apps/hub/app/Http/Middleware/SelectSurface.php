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
 * Binds a request to one web surface before its session starts: only that surface's host answers (any other Host is an
 * unknown resource), and the session cookie is the surface's own, so a session is never read by the other surface.
 */
final readonly class SelectSurface
{
    public const string ATTRIBUTE = 'signport.surface';

    public function __construct(private Surfaces $surfaces) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, string $surface): Response
    {
        $expected = $surface === Surfaces::CONSOLE ? $this->surfaces->consoleHost() : $this->surfaces->appHost();
        if (strtolower((string) $request->headers->get('Host')) !== $expected) {
            throw new NotFoundHttpException;
        }
        $request->attributes->set(self::ATTRIBUTE, $surface);
        config(['session.cookie' => $this->surfaces->cookieName($surface)]);

        return $next($request);
    }

    public static function of(Request $request): ?string
    {
        $surface = $request->attributes->get(self::ATTRIBUTE);

        return is_string($surface) ? $surface : null;
    }
}
