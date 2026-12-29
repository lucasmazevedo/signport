<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

/** What an entry point may ask for by name (ADR-0026). Whatever is not asked by name stays closed in staging. */
enum Capability
{
    case InstallationAndKeys;
    case Requests;
    case CertificateSelection;
    case CertificateInspection;

    /** Every case is decided here: a new one without an answer fails instead of opening. */
    public function openInStaging(): bool
    {
        return match ($this) {
            self::InstallationAndKeys, self::Requests, self::CertificateSelection, self::CertificateInspection => true,
        };
    }
}
