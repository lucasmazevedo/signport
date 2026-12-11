<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use RuntimeException;

/** A certificate that was not inspected. The reason is a fixed word; no certificate content is ever in it. */
final class CertificateRefused extends RuntimeException
{
    public function __construct(public readonly string $reason)
    {
        parent::__construct('certificate refused: '.$reason);
    }
}
