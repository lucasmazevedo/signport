<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

use SensitiveParameter;

/**
 * What finalization needs from the Engine, in the Hub's own terms. The Engine decides what is signed and valid; this
 * port only carries the questions and brings back what it observed, already sorted by what the Hub may do next (the
 * adapter over the HTTP client does that sorting, so the domain never reads a status code). Nothing here signs.
 */
interface FinalizationEngine
{
    /**
     * Completes a preparation with the raw signature. The key is the stable one of the operation: a repeat with the
     * same preparation, attempt, signature and key can only give the same answer.
     */
    public function complete(string $preparationId, string $attemptId, #[SensitiveParameter] string $signature, string $certificateSha256, string $key): CompletionResult;

    /** Asks the Engine to validate a stored artifact against the expected policy and certificate. */
    public function startValidation(string $artifactRef, string $sha256, string $policy, string $certificateSha256, string $key): ValidationStart;

    /** Reads a validation report; the answer is bound to the id and the artifact digest. */
    public function readValidation(string $validationId, string $sha256): ValidationRead;
}
