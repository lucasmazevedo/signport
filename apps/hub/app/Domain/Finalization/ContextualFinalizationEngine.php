<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/** An Engine that sends nothing until it knows the time left and, for a validation, what was expected of it. */
interface ContextualFinalizationEngine extends FinalizationEngine
{
    public function within(EngineCallContext $context): FinalizationEngine;
}
