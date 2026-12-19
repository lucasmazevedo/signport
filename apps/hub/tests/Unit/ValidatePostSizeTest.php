<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Middleware\ValidatePostSizeExceptUploads;
use Illuminate\Http\Exceptions\PostTooLargeException;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** A declared length no php.ini `post_max_size` allows (1 TiB). */
function psRequest(string $method, string $path): Request
{
    return Request::create($path, $method, server: ['CONTENT_LENGTH' => (string) (1 << 40), 'CONTENT_TYPE' => 'application/pdf']);
}

it('keeps the declared-size check on every route except the two upload routes', function (string $method, string $path, bool $exempt): void {
    $middleware = new ValidatePostSizeExceptUploads;
    $next = static fn (): Response => new Response('ok');
    if ($exempt) {
        expect($middleware->handle(psRequest($method, $path), $next)->getContent())->toBe('ok');

        return;
    }
    expect(fn () => $middleware->handle(psRequest($method, $path), $next))->toThrow(PostTooLargeException::class);
})->with([
    'first version' => ['POST', '/documentos', true],
    'next version' => ['POST', '/documentos/0190a000-0000-7000-8000-000000000001/versoes', true],
    'a GET of the same path' => ['GET', '/documentos', false],
    'another route' => ['POST', '/entrar', false],
    'a look-alike path' => ['POST', '/documentos/x/versoes', false],
    'the download route' => ['POST', '/documentos/0190a000-0000-7000-8000-000000000001/versoes/1/arquivo', false],
]);
