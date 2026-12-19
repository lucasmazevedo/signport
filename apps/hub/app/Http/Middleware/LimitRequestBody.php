<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Http\UploadRoutes;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Bodies above the configured limit answer 413 PAYLOAD_TOO_LARGE, whatever Content-Length claims. Every route has
 * max_body_bytes, except the document upload routes (one raw PDF, max_document_bytes), whose body is never buffered
 * here: the intake reads it in chunks and counts the bytes it really receives.
 */
final class LimitRequestBody
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $upload = UploadRoutes::matches($request);
        $limit = config()->integer($upload ? 'signport.max_document_bytes' : 'signport.max_body_bytes');
        $declared = $request->headers->get('Content-Length');

        if ($declared !== null && (int) $declared > $limit) {
            throw new HttpException(413);
        }

        // PHP consumes multipart bodies before the application runs, so one sent without Content-Length cannot be
        // measured here. No operation accepts multipart, so it is refused.
        if (str_starts_with(strtolower((string) $request->headers->get('Content-Type')), 'multipart/')) {
            throw new HttpException(422);
        }

        if ($upload) {
            return $next($request);
        }

        // Read at most one byte past the limit, so an oversized body is never buffered whole.
        $read = stream_get_contents($request->getContent(true), $limit + 1);

        // An unreadable body is refused as well, never passed on as empty.
        if ($read === false || strlen($read) > $limit) {
            throw new HttpException(413);
        }

        return $next($request);
    }
}
