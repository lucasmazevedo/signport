<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

/** The internal revocation reasons that an action of this build sets (plan §8.3). */
enum AuthorizationRevocationReason: string
{
    case UserCancelled = 'user_cancelled';
    case AttemptCancelled = 'attempt_cancelled';
    case KeyRevoked = 'key_revoked';
    case RestoreRecovery = 'restore_recovery';
    case IntegrityHold = 'integrity_hold';
    case Superseded = 'superseded';
    case Security = 'security';
    case AuthorityRevoked = 'authority_revoked';
}
