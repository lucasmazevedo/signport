<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http;

/** The canonical registry codes the Hub emits so far (packages/protocol/errors/registry.json). */
enum ErrorCode: string
{
    case ValidationFailed = 'VALIDATION_FAILED';
    case Unauthenticated = 'UNAUTHENTICATED';
    case AuthorizationInvalid = 'AUTHORIZATION_INVALID';
    case AuthorizationRevoked = 'AUTHORIZATION_REVOKED';
    case AuthorizationExpired = 'AUTHORIZATION_EXPIRED';
    case Replay = 'REPLAY';
    case Forbidden = 'FORBIDDEN';
    case NotFound = 'NOT_FOUND';
    case Conflict = 'CONFLICT';
    case IdempotencyConflict = 'IDEMPOTENCY_CONFLICT';
    case AttemptNotActive = 'ATTEMPT_NOT_ACTIVE';
    case ConsentRequired = 'CONSENT_REQUIRED';
    case PreparationExpired = 'PREPARATION_EXPIRED';
    case PayloadTooLarge = 'PAYLOAD_TOO_LARGE';
    case RateLimited = 'RATE_LIMITED';
    case InternalError = 'INTERNAL_ERROR';
    case ServiceUnavailable = 'SERVICE_UNAVAILABLE';

    public function status(): int
    {
        return match ($this) {
            self::ValidationFailed => 422,
            self::Unauthenticated, self::AuthorizationInvalid => 401,
            self::Forbidden => 403,
            self::NotFound => 404,
            self::Conflict, self::IdempotencyConflict, self::AttemptNotActive, self::ConsentRequired,
            self::AuthorizationRevoked, self::Replay => 409,
            self::PreparationExpired, self::AuthorizationExpired => 410,
            self::PayloadTooLarge => 413,
            self::RateLimited => 429,
            self::InternalError => 500,
            self::ServiceUnavailable => 503,
        };
    }

    public function retryable(): bool
    {
        return $this === self::RateLimited || $this === self::ServiceUnavailable;
    }

    public function message(): string
    {
        return match ($this) {
            self::ValidationFailed => 'The request is invalid.',
            self::Unauthenticated => 'Authentication is required.',
            self::AuthorizationInvalid => 'The authorization is not valid.',
            self::AuthorizationRevoked => 'The authorization was revoked.',
            self::AuthorizationExpired => 'The authorization has expired.',
            self::Replay => 'The authorization was already used.',
            self::Forbidden => 'The request is not allowed.',
            self::NotFound => 'The resource was not found.',
            self::Conflict => 'The resource state does not allow this.',
            self::IdempotencyConflict => 'The idempotency key was used for a different request.',
            self::AttemptNotActive => 'The signing attempt is no longer usable.',
            self::ConsentRequired => 'Consent is required.',
            self::PreparationExpired => 'The preparation has expired.',
            self::PayloadTooLarge => 'The request body is too large.',
            self::RateLimited => 'Too many requests.',
            self::InternalError => 'An internal error occurred.',
            self::ServiceUnavailable => 'The service is unavailable.',
        };
    }
}
