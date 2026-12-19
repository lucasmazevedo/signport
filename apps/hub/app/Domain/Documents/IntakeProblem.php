<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** Why a body was refused at intake. Stable codes: callers map them to their own contract. */
enum IntakeProblem: string
{
    case Empty = 'empty';
    case NotPdf = 'not_pdf';
    case TooLarge = 'too_large';
    /** The stream failed, or ended before the length the sender declared. */
    case Incomplete = 'incomplete';
}
