<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http;

use Illuminate\Http\Request;

/**
 * The only routes whose body may exceed max_body_bytes: one PDF as the raw request body (MVP-2). They are recognized by
 * method and path because the body limit runs before routing. Every other request keeps the 64 KiB limit, and no route
 * accepts multipart. A test ties this list to the registered routes, so a new upload route cannot go unnoticed.
 */
final class UploadRoutes
{
    public const string FIRST_VERSION = '#\A/documentos\z#';

    public const string NEXT_VERSION = '#\A/documentos/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/versoes\z#';

    public static function matches(Request $request): bool
    {
        if ($request->getMethod() !== 'POST') {
            return false;
        }
        $path = $request->getPathInfo();

        return preg_match(self::FIRST_VERSION, $path) === 1 || preg_match(self::NEXT_VERSION, $path) === 1;
    }
}
