<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Consent;

/** The manifest the signer is shown: its RFC 8785 bytes and their SHA-256 (consent-manifest.schema.json). */
final readonly class ConsentManifest
{
    public function __construct(public string $canonical, public string $sha256) {}
}
