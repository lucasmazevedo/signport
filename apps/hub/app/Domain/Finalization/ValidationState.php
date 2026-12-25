<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

enum ValidationState
{
    case Running;
    case Completed;
    case Failed;
    case Unknown;
    case Later;
}
