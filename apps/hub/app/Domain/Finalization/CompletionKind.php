<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

enum CompletionKind
{
    case Completed;
    case Refused;
    case Unknown;
    case Contradiction;
    case Misconfigured;
    case Later;
}
