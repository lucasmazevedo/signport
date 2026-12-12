<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

enum RecoveryEvent: string
{
    case Opened = 'opened';
    case Invocation = 'invocation';
    case Abandoned = 'abandoned';
    case StepCompleted = 'step_completed';
    case Finished = 'finished';
    case Closed = 'closed';
}
