<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Sign;

use Illuminate\Http\Response;

/**
 * `/sign/{request}`, where a signing link lands. It looks nothing up and opens no session (an arrival from another site
 * carries no cookie, and a new session here would sign the person out). Its one script takes the token out of the
 * address bar first, then hands it to the same origin in a POST body. Nothing from anywhere else is loaded.
 */
final class SignEntryController
{
    private const string STYLE = 'body{font-family:system-ui,sans-serif;margin:0;background:#f8f9fb;color:#1b1f27}main{max-width:32rem;margin:15vh auto;padding:1.5rem}';

    private const string SCRIPT = <<<'JS'
        (async()=>{const found=location.hash.match(/^#t=([A-Za-z0-9_-]{43})$/);history.replaceState(null,'',location.pathname);
        const base=location.pathname.replace(/\/$/,'');
        if(!found){location.replace(base+'/revisar');return;}
        try{await fetch(base+'/sessao',{credentials:'same-origin'});
        const csrf=document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]*)/);
        const answer=await fetch(base+'/convite',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','Accept':'application/json','X-XSRF-TOKEN':csrf?decodeURIComponent(csrf[1]):''},body:JSON.stringify({token:found[1]})});
        if(!answer.ok)throw new Error('refused');location.replace(base+'/revisar');
        }catch(e){document.getElementById('estado').textContent='Não foi possível abrir o convite. Aguarde um instante e abra o link novamente.';}})();
        JS;

    public function __invoke(): Response
    {
        $hash = static fn (string $content): string => "'sha256-".base64_encode(hash('sha256', $content, true))."'";
        $page = '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            .'<meta name="robots" content="noindex"><link rel="icon" href="data:,"><title>Convite para assinar · SignPort</title><style>'.self::STYLE.'</style></head>'
            .'<body><main><h1>Convite para assinar</h1><p id="estado" role="status">Abrindo o convite…</p>'
            .'<noscript><p>Ative o JavaScript para abrir o convite.</p></noscript></main><script>'.self::SCRIPT.'</script></body></html>';

        return new Response($page, 200, [
            'Content-Type' => 'text/html; charset=UTF-8',
            'Cache-Control' => 'no-store',
            'Content-Security-Policy' => "default-src 'none'; script-src ".$hash(self::SCRIPT).'; style-src '.$hash(self::STYLE)
                ."; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            'Referrer-Policy' => 'no-referrer',
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
        ]);
    }
}
