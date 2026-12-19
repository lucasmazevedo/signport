<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Storage;

use RuntimeException;

/** A body that cannot become an original: the fault is the sender's, never the storage's (that is StorageProblem). */
final class IngestRefused extends RuntimeException
{
    private function __construct(public readonly string $reason)
    {
        parent::__construct('the document body was refused');
    }

    public static function empty(): self
    {
        return new self('empty');
    }

    public static function notPdf(): self
    {
        return new self('not_pdf');
    }

    public static function tooLarge(): self
    {
        return new self('too_large');
    }

    /** The stream failed or ended before the sender finished. */
    public static function interrupted(): self
    {
        return new self('interrupted');
    }
}
