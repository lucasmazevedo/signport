<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

use SensitiveParameter;

/**
 * The binding of this build until the Engine client of MVP-5 preparation (PR #107) is integrated and adapted. It learns
 * nothing and decides nothing: completion waits (the worker retries without counting), and no validation is ever started.
 * It exists so that the worker can never invent an answer.
 */
final class UnconfiguredFinalizationEngine implements FinalizationEngine
{
    public function complete(string $preparationId, string $attemptId, #[SensitiveParameter] string $signature, string $certificateSha256, string $key): CompletionResult
    {
        return CompletionResult::misconfigured();
    }

    public function startValidation(string $artifactRef, string $sha256, string $policy, string $certificateSha256, string $key): ValidationStart
    {
        return ValidationStart::unknown();
    }

    public function readValidation(string $validationId, string $sha256): ValidationRead
    {
        return ValidationRead::unknown();
    }
}
