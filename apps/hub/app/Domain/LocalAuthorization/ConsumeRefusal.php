<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

/** The public refusals of consumption (hub-authorization.v1.yaml, plan §12.1). */
enum ConsumeRefusal: string
{
    case Invalid = 'AUTHORIZATION_INVALID';
    case Replay = 'REPLAY';
    case Revoked = 'AUTHORIZATION_REVOKED';
    case Expired = 'AUTHORIZATION_EXPIRED';
    case AttemptNotActive = 'ATTEMPT_NOT_ACTIVE';
    case Unavailable = 'SERVICE_UNAVAILABLE';
}
