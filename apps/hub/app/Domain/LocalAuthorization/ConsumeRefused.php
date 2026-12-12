<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use RuntimeException;

/**
 * A consumption that granted no authority. The phase of plan §12.1 and the reason are for the audit only; the
 * authorization is named only after the persisted lookup.
 */
final class ConsumeRefused extends RuntimeException
{
    public function __construct(
        public readonly ConsumeRefusal $refusal,
        public readonly string $phase,
        public readonly string $reason,
        public readonly ?string $authorizationId = null,
        public readonly ?string $tenantId = null,
    ) {
        parent::__construct("authorization consumption refused: {$refusal->value}");
    }
}
