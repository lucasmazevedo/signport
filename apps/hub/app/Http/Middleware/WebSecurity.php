<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Http\Surfaces;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Vite;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;

/**
 * The headers of the React pages: scripts and styles only from this origin (and, in development, from the running
 * Vite server), no framing, nothing cached, no referrer. Inline style attributes are allowed because the interface
 * libraries position popovers with them; inline script and inline style elements are not.
 */
final class WebSecurity
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        [$sources, $connect] = $this->development();
        if ($sources !== '') {
            // Only with the dev server: its React preamble is an inline script and it adds <style> elements. Both carry
            // this nonce, chosen before the page is rendered.
            $sources .= " 'nonce-".Vite::useCspNonce()."'";
        }
        $response = $next($request);
        $response->headers->set('Content-Security-Policy', implode('; ', [
            "default-src 'none'",
            "script-src 'self'$sources",
            "style-src 'self'$sources",
            "style-src-attr 'unsafe-inline'",
            "img-src 'self' data:",
            "font-src 'self'",
            "connect-src 'self'$connect",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
        ]));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        // Readable by the page's own script, which sends it back in X-XSRF-TOKEN.
        // In the single-domain profile the Console's cookie is scoped to its path, so it does not replace the App's.
        $path = SelectSurface::of($request) === Surfaces::CONSOLE ? (app(Surfaces::class)->consolePrefix() ?: '/') : '/';
        $response->headers->setCookie(Cookie::create('XSRF-TOKEN', $request->session()->token(), 0, $path, null, true, false, false, Cookie::SAMESITE_STRICT));

        return $response;
    }

    /** @return array{string, string} the extra script/style sources and connect sources of a running Vite dev server */
    private function development(): array
    {
        $hot = public_path('hot');
        if (app()->environment('production', 'staging') || ! is_file($hot)) {
            return ['', ''];
        }
        $url = trim((string) file_get_contents($hot));
        if (preg_match('#\Ahttps?://[A-Za-z0-9.\[\]:-]+\z#', $url) !== 1) {
            return ['', ''];
        }
        $socket = preg_replace('#\Ahttp#', 'ws', $url);

        return [' '.$url, ' '.$url.' '.$socket];
    }
}
