<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

/** Security capabilities that must be complete before an authorization action is usable (plan §13.1, §19). */
enum StageDependency
{
    case ObservationAndIncidentGating;
    case RestoreEnforcement;
    case Issuance;
}
