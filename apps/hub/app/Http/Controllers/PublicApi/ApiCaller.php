<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\PublicApi;

use App\Domain\Documents\ApplicationIdentity;
use App\Http\Controllers\Api\V1\Support\JsonRequest;
use App\Http\Middleware\AuthenticateApplication;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** What the public API controllers share: the caller, the required idempotency key and the shape of an answer. */
final class ApiCaller
{
    /** Built only from the authenticated credential, never from anything else in the request. */
    public static function identity(Request $request): ApplicationIdentity
    {
        $principal = AuthenticateApplication::principal($request);

        return new ApplicationIdentity($principal->tenantId, $principal->applicationId, $principal->credentialId);
    }

    public static function idempotencyKey(Request $request): string
    {
        return JsonRequest::idempotencyKey($request) ?? throw new UnprocessableEntityHttpException('Idempotency-Key is required');
    }

    /** @param array<string, mixed> $body */
    public static function answer(array $body, int $status = 200): JsonResponse
    {
        return new JsonResponse($body, $status, ['Cache-Control' => 'no-store']);
    }

    /** @param array{replayed: bool, body: array<string, mixed>} $result 201 the first time, 200 for a repeat */
    public static function created(array $result): JsonResponse
    {
        $response = self::answer($result['body'], $result['replayed'] ? 200 : 201);
        if ($result['replayed']) {
            $response->headers->set('Idempotent-Replay', 'true');
        }

        return $response;
    }
}
