<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

use RuntimeException;

/**
 * A body that cannot become a document version. The reason is a code, never the content or the file name. Other
 * refusals of intake (a missing document, a role that may not write, an archived document) are DomainRefused; a
 * storage that cannot be used is StorageProblem.
 */
final class IntakeRefused extends RuntimeException
{
    private function __construct(public readonly IntakeProblem $problem)
    {
        parent::__construct($problem->value);
    }

    public static function because(IntakeProblem $problem): self
    {
        return new self($problem);
    }
}
