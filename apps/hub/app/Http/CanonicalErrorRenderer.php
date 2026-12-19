<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http;

use App\Domain\DomainRefused;
use App\Domain\Installation\ActionRefused;
use App\Domain\Installation\IdentityUnavailable;
use App\Domain\LocalAuthorization\ConsumeRefused;
use App\Domain\LocalAuthorization\IssuanceRefused;
use App\Domain\Refusal;
use App\Http\Middleware\CorrelationId;
use App\Http\Middleware\SelectSurface;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

/**
 * Renders every failure as the canonical HttpError. The message is fixed per code, so exception text,
 * stack traces and request data never reach a response.
 */
final class CanonicalErrorRenderer
{
    public static function render(Throwable $e, Request $request): Response
    {
        $code = self::code($e);
        $correlationId = CorrelationId::of($request);
        $headers = [CorrelationId::HEADER => $correlationId, 'Cache-Control' => 'no-store'];

        if ($code === ErrorCode::RateLimited) {
            $retryAfter = $e instanceof HttpExceptionInterface ? ($e->getHeaders()['Retry-After'] ?? null) : null;
            $headers['Retry-After'] = (string) max(1, is_numeric($retryAfter) ? (int) $retryAfter : 1);
        }

        // The web surfaces answer a person with a page; every other route answers with the canonical error.
        if (SelectSurface::of($request) !== null) {
            $page = Inertia::render('error', ['status' => $code->status()])->toResponse($request);
            if ($page instanceof Response) {
                $page->setStatusCode($code->status());
                $page->headers->add($headers);

                return $page;
            }
        }

        return new JsonResponse([
            'code' => $code->value,
            'message' => $code->message(),
            'correlation_id' => $correlationId,
            // The host never repeats a consume (C-04): no error of that operation is retryable, whatever produced it.
            'retryable' => ! $request->is('api/v1/local/authorizations/consume') && $code->retryable(),
        ], $code->status(), $headers);
    }

    private static function code(Throwable $e): ErrorCode
    {
        return match (true) {
            $e instanceof ActionRefused, $e instanceof IdentityUnavailable, $e instanceof KeyringUnavailable => ErrorCode::ServiceUnavailable,
            $e instanceof ValidationException => ErrorCode::ValidationFailed,
            // Uniform: the reason never reaches the response (plan §12.1).
            $e instanceof JwsRejected => ErrorCode::AuthorizationInvalid,
            $e instanceof AuthenticationException => ErrorCode::Unauthenticated,
            $e instanceof IssuanceRefused, $e instanceof ConsumeRefused => ErrorCode::from($e->refusal->value),
            $e instanceof DomainRefused => match ($e->refusal) {
                Refusal::NotFound => ErrorCode::NotFound,
                Refusal::Conflict => ErrorCode::Conflict,
                Refusal::Forbidden => ErrorCode::Forbidden,
                Refusal::Unavailable => ErrorCode::ServiceUnavailable,
                Refusal::IdempotencyConflict => ErrorCode::IdempotencyConflict,
            },
            $e instanceof HttpExceptionInterface => self::fromStatus($e->getStatusCode()),
            default => ErrorCode::InternalError,
        };
    }

    private static function fromStatus(int $status): ErrorCode
    {
        return match ($status) {
            400, 415, 422 => ErrorCode::ValidationFailed,
            401 => ErrorCode::Unauthenticated,
            // 419 is the framework's CSRF status; the contract answers 403 (C-03).
            403, 419 => ErrorCode::Forbidden,
            404, 405 => ErrorCode::NotFound,
            413 => ErrorCode::PayloadTooLarge,
            429 => ErrorCode::RateLimited,
            503 => ErrorCode::ServiceUnavailable,
            default => ErrorCode::InternalError,
        };
    }
}
