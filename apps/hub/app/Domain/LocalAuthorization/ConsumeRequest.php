<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use SensitiveParameter;

/** The schema-valid body of a consume request: the capability and the values the host is about to sign with. */
final readonly class ConsumeRequest
{
    public function __construct(
        #[SensitiveParameter] public string $jws,
        public string $attemptId,
        public string $certificateSha256,
        public string $signedAttributesDigestB64,
        public ?string $sourcePrefix = null,
    ) {}
}
