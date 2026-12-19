<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Documents;

use App\Http\Surfaces;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * The PDF viewer's worker, served by the Hub and not as a static file: a worker is governed by the Content-Security-Policy
 * of its own response, not by the page's, so the policy must not depend on how a web server serves public/build. The bytes
 * are the built file of the pinned package version. The worker parses untrusted PDFs, so its policy lets it load scripts
 * and data only from the folder of that version on the App origin: no eval, no WebAssembly, no other network and no other
 * path of this origin (not the person's documents). `private`: the response carries the request's correlation id.
 */
final readonly class PdfWorkerController
{
    public function __construct(private Surfaces $surfaces) {}

    public function __invoke(string $version): Response
    {
        $file = public_path("build/pdfjs/$version/pdf.worker.min.js");
        if (preg_match('/\A\d+\.\d+\.\d+\z/', $version) !== 1 || ! is_file($file)) {
            throw new NotFoundHttpException;
        }
        // A file that cannot be read, or an empty one (a build in progress), is never answered as a cacheable worker.
        $code = is_readable($file) ? file_get_contents($file) : false;
        if ($code === false || $code === '') {
            return new Response('', 503, ['Cache-Control' => 'no-store']);
        }
        $data = $this->surfaces->appOrigin()."/build/pdfjs/$version/";

        return new Response($code, 200, [
            'Content-Type' => 'text/javascript; charset=utf-8',
            'Content-Security-Policy' => "default-src 'none'; script-src $data; connect-src $data",
            'X-Content-Type-Options' => 'nosniff',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            // The path names the exact version of the package.
            'Cache-Control' => 'private, max-age=31536000, immutable',
        ]);
    }
}
