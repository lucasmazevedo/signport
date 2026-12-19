<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Documents;

use App\Domain\Documents\DocumentLibrary;
use App\Domain\Documents\VersionContent;
use App\Infrastructure\Storage\StorageProblem;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\HeaderUtils;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * The stored bytes of a version, for the signed-in person's workspace. Both routes answer an attachment, so the browser
 * never opens the original as a page on this origin: the preview is the page's own script reading the same bytes into
 * its canvas renderer. There is no public file URL; each request is authorized, and re-verified against the recorded
 * hash, on its own.
 */
final readonly class DocumentFileController
{
    public function __construct(private DocumentLibrary $library, private ActingUser $acting) {}

    public function download(Request $request, string $document, int $number): Response
    {
        return $this->deliver($request, $document, $number, 'download');
    }

    public function preview(Request $request, string $document, int $number): Response
    {
        return $this->deliver($request, $document, $number, 'preview');
    }

    private function deliver(Request $request, string $document, int $number, string $kind): Response
    {
        try {
            $content = $this->library->content($this->acting->of($request), $document, $number, $kind);
        } catch (StorageProblem $problem) {
            // The file is missing, or no longer what was recorded: it is not served, and the person is told why.
            report($problem);
            throw new HttpException(503);
        }

        return self::response($content);
    }

    private static function response(VersionContent $content): Response
    {
        return new Response($content->bytes, 200, [
            'Content-Type' => 'application/pdf',
            'Content-Length' => (string) strlen($content->bytes),
            'Content-Disposition' => HeaderUtils::makeDisposition(HeaderUtils::DISPOSITION_ATTACHMENT, $content->downloadName, self::ascii($content->downloadName)),
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'no-store, private',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            'Referrer-Policy' => 'no-referrer',
        ]);
    }

    /** The plain fallback of the header: letters, digits, dot, dash and underscore only. */
    private static function ascii(string $name): string
    {
        $plain = (string) preg_replace('/[^A-Za-z0-9._-]+/', '_', (string) iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $name));

        return trim($plain, '._') === '' ? 'documento.pdf' : $plain;
    }
}
