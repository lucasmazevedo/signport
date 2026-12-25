<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization\DTOs;

/** Claims of a selection authorization (ADR-0022): they bind one signing request and never a certificate. */
final readonly class SelectionClaims
{
    /**
     * @param  list<string>  $digestAlgorithms
     * @param  list<string>  $signatureAlgorithms
     */
    public function __construct(
        public string $iss,
        public string $aud,
        public int $iat,
        public int $nbf,
        public int $exp,
        public string $jti,
        public string $instanceId,
        public string $transactionId,
        public string $documentId,
        public string $documentVersionId,
        public string $origin,
        public string $purpose,
        public string $disclosure,
        public array $digestAlgorithms,
        public array $signatureAlgorithms,
        public string $documentTitle,
        public string $locale,
    ) {}
}
