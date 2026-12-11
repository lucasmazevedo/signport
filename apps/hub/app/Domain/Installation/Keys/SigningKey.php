<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation\Keys;

use App\Domain\Installation\Mode;

/** A row of authorization_signing_keys. "verificationOpen" is verify_until > database clock at the read. */
final readonly class SigningKey
{
    public function __construct(
        public string $kid,
        public string $thumbprint,
        public string $publicJwk,
        public KeyStatus $status,
        public Mode $environment,
        public bool $verificationOpen,
    ) {}

    /** Whether JWKS publishes it (tombstones are checked separately). */
    public function isPublishable(): bool
    {
        return $this->status === KeyStatus::Pending || $this->isTrusted();
    }

    /** Whether a token it signed may still be accepted (tombstones are checked separately). */
    public function isTrusted(): bool
    {
        return $this->status === KeyStatus::Active || ($this->status === KeyStatus::VerifyOnly && $this->verificationOpen);
    }
}
