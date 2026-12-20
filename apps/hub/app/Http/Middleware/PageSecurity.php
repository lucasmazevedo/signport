<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;

/** The pages of the signer: never cached, never framed, no script and no third-party resource; one style, by its hash. */
final class PageSecurity
{
    public const string STYLE = 'body{font-family:system-ui,sans-serif;margin:0;background:#f8f9fb;color:#1b1f27;line-height:1.5}'
        .'main{max-width:36rem;margin:2rem auto;padding:1.25rem;background:#fff;border:1px solid #e3e6ec;border-radius:12px}'
        .'code{overflow-wrap:anywhere;font-size:.85em}a{color:#1d4ed8}button{font:inherit;padding:.6rem 1rem;border-radius:8px;border:1px solid #1d4ed8;background:#1d4ed8;color:#fff;cursor:pointer}';

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('Content-Security-Policy', "default-src 'none'; style-src 'sha256-".base64_encode(hash('sha256', self::STYLE, true))."'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        // Readable by same-origin scripts, which send it back in X-XSRF-TOKEN.
        $response->headers->setCookie(Cookie::create('XSRF-TOKEN', $request->session()->token(), 0, '/', null, true, false, false, Cookie::SAMESITE_STRICT));

        return $response;
    }
}
