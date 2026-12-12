<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

/** The public refusals of issuance and replay (hub-authorization.v1.yaml, IssueConflict and the gates). */
enum IssuanceRefusal: string
{
    case NotFound = 'NOT_FOUND';
    case Conflict = 'CONFLICT';
    case IdempotencyConflict = 'IDEMPOTENCY_CONFLICT';
    case AttemptNotActive = 'ATTEMPT_NOT_ACTIVE';
    case ConsentRequired = 'CONSENT_REQUIRED';
    case PreparationExpired = 'PREPARATION_EXPIRED';
    case Unavailable = 'SERVICE_UNAVAILABLE';
}
