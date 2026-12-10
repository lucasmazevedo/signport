<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** C-02: a canonical UUID is echoed; a malformed value is refused, never silently replaced. */
final class CorrelationId
{
    public const string HEADER = 'X-Correlation-Id';

    private const string ATTRIBUTE = 'signport.correlation_id';

    private const string CANONICAL_UUID = '/\A[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/';

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $values = $request->headers->all(self::HEADER);

        if ($values !== []) {
            $value = $values[0] ?? '';

            if (count($values) !== 1 || preg_match(self::CANONICAL_UUID, $value) !== 1) {
                throw new UnprocessableEntityHttpException('malformed correlation id');
            }

            $request->attributes->set(self::ATTRIBUTE, $value);
        }

        $correlationId = self::of($request);
        $response = $next($request);
        $response->headers->set(self::HEADER, $correlationId);

        return $response;
    }

    /** The request's correlation id, generated on first use when the client sent none that is valid. */
    public static function of(Request $request): string
    {
        $value = $request->attributes->get(self::ATTRIBUTE);

        if (! is_string($value)) {
            $value = (string) Str::uuid7();
            $request->attributes->set(self::ATTRIBUTE, $value);
        }

        return $value;
    }
}
