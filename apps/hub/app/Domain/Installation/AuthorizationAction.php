<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

enum AuthorizationAction: string
{
    case Issue = 'issue';
    case Replay = 'replay';
    case Consume = 'consume';
    case Revoke = 'revoke';
    case StartAttempt = 'start_attempt';
}
