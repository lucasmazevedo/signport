<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/**
 * What a report said. The three booleans are established by the adapter from the report's own signature entries and
 * checks (a valid signature by the expected certificate whose policy check passed), never from fields that only echo
 * the request. `decision` is null while the validation runs or when its execution failed.
 */
final readonly class ValidationRead
{
    /**
     * @param  array<string, string>  $dimensions  check name to status, no free text
     * @param  list<string>  $reasonCodes
     */
    private function __construct(
        public ValidationState $state,
        public ?string $decision = null,
        public bool $signatureValid = false,
        public bool $certificateBound = false,
        public bool $policyPassed = false,
        public array $dimensions = [],
        public array $reasonCodes = [],
    ) {}

    public static function running(): self
    {
        return new self(ValidationState::Running);
    }

    /** The execution ended without a decision. */
    public static function failed(): self
    {
        return new self(ValidationState::Failed);
    }

    /** No trustworthy answer (transport fault, a report that contradicts itself, another digest). */
    public static function unknown(): self
    {
        return new self(ValidationState::Unknown);
    }

    /**
     * @param  'valid'|'invalid'|'indeterminate'  $decision
     * @param  array<string, string>  $dimensions
     * @param  list<string>  $reasonCodes
     */
    public static function decided(string $decision, bool $signatureValid, bool $certificateBound, bool $policyPassed, array $dimensions, array $reasonCodes): self
    {
        return new self(ValidationState::Completed, $decision, $signatureValid, $certificateBound, $policyPassed, $dimensions, $reasonCodes);
    }
}
