<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/** What a person or an application may know about the result of one signing request. No path, no bytes, no raw data. */
final readonly class SignedResult
{
    /**
     * @param  list<array{kind: string, at: string}>  $timeline
     * @param  ?array{decision: ?string, executionStatus: string, validatedAt: string, signatureValid: bool, certificateBound: bool, policyPassed: bool, dimensions: array<string, string>, reasonCodes: list<string>}  $validation
     */
    public function __construct(
        public string $requestId,
        public string $tenantId,
        public string $documentId,
        public string $fileName,
        public int $versionNumber,
        public string $purpose,
        public string $state,
        public ?string $expiresAt,
        public bool $signedAvailable,
        public ?int $signedSize,
        public ?string $publishedAt,
        public ?array $validation,
        public array $timeline,
    ) {}

    /** Every result of this build is a sandbox result: operational signing is off. */
    public function environment(): string
    {
        return 'sandbox';
    }
}
