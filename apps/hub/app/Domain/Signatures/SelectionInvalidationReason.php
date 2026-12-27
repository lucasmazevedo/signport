<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

/** Why an operator withdraws a selection. A closed list, so that nothing about a person reaches the record. */
enum SelectionInvalidationReason: string
{
    case WrongCertificate = 'wrong_certificate';
    case Security = 'security';
    case Restore = 'restore';
    case Operator = 'operator';
    case KeyRevoked = 'key_revoked';
}
