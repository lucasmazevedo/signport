<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web;

use Illuminate\Http\Response;

/**
 * `/sign/{request}` until hosted signing (MVP-4): an honest page. It looks nothing up, so it says nothing about whether
 * a request exists, and it runs no script, so the token in the fragment is never read or sent anywhere.
 */
final class SignPlaceholderController
{
    private const string STYLE = 'body{font-family:system-ui,sans-serif;margin:0;background:#f8f9fb;color:#1b1f27}main{max-width:32rem;margin:15vh auto;padding:1.5rem}';

    private const string PAGE = '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
        .'<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="icon" href="data:,">'
        .'<title>Assinatura ainda indisponível · SignPort</title>'
        .'<style>'.self::STYLE.'</style>'
        .'</head><body><main><h1>A assinatura por este link ainda não está disponível</h1>'
        .'<p>Este ambiente é de desenvolvimento. A página de assinatura chega em uma próxima entrega; nada foi assinado e este link não foi usado.</p>'
        .'<p>Guarde o link ou peça um novo a quem o enviou.</p></main></body></html>';

    public function __invoke(): Response
    {
        return new Response(self::PAGE, 200, [
            'Content-Type' => 'text/html; charset=UTF-8',
            'Cache-Control' => 'no-store',
            'Content-Security-Policy' => "default-src 'none'; style-src 'sha256-".base64_encode(hash('sha256', self::STYLE, true))."'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            'Referrer-Policy' => 'no-referrer',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
