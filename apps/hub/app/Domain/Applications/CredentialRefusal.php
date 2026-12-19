<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

/** Why a bearer token was not accepted. The answer to the caller is one and the same; the reason is for the audit only. */
enum CredentialRefusal: string
{
    case Malformed = 'malformed';
    case Unknown = 'unknown';
    case Secret = 'secret';
    case Revoked = 'revoked';
    case Expired = 'expired';
    case Application = 'application';
    case Workspace = 'workspace';
}
