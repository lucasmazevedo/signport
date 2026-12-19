<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Http\UploadRoutes;
use Closure;
use Illuminate\Http\Middleware\ValidatePostSize;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Laravel's own check of the declared body size against PHP's `post_max_size` (128K in the image), except on the two
 * document upload routes. Their body is one raw `application/pdf` stream, which PHP never parses or buffers into
 * `$_POST`, and which `LimitRequestBody` and the intake service bound to `max_document_bytes`. `post_max_size` stays low
 * for every other request, so PHP still refuses a large form or multipart body before any application code runs.
 */
final class ValidatePostSizeExceptUploads extends ValidatePostSize
{
    public function handle($request, Closure $next): Response
    {
        $response = $request instanceof Request && UploadRoutes::matches($request) ? $next($request) : parent::handle($request, $next);

        return $response instanceof Response ? $response : throw new \LogicException('the next middleware did not return a response');
    }
}
