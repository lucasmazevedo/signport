<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Documents;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * The PDF viewer's worker, served by the Hub and not as a static file: a worker is governed by the Content-Security-Policy
 * of its own response, not by the page's, so the policy must not depend on how a web server serves public/build. The bytes
 * are the built file of the pinned package version; the policy lets it load scripts and data from this origin only, with
 * no eval, no WebAssembly and no other network.
 */
final class PdfWorkerController
{
    public const string POLICY = "default-src 'none'; script-src 'self'; connect-src 'self'";

    public function __invoke(string $version): Response
    {
        $file = public_path("build/pdfjs/$version/pdf.worker.min.js");
        if (preg_match('/\A\d+\.\d+\.\d+\z/', $version) !== 1 || ! is_file($file)) {
            throw new NotFoundHttpException;
        }

        return new Response((string) file_get_contents($file), 200, [
            'Content-Type' => 'text/javascript; charset=utf-8',
            'Content-Security-Policy' => self::POLICY,
            'X-Content-Type-Options' => 'nosniff',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            // The path names the exact version of the package.
            'Cache-Control' => 'public, max-age=31536000, immutable',
        ]);
    }
}
