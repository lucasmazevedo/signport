<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

/**
 * What has to be right around a staging installation before it opens anything (ADR-0026, item 1). It is a public server
 * with synthetic data: anything missing, relaxed or unexpected keeps it closed.
 */
final readonly class StagingProfile
{
    /** A name over https: no port, no address, no single label. Whether it is the approved one is the list's to say. */
    private const string ORIGIN = '#\Ahttps://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]\z#';

    public function __construct(
        private string $runtimeEnvironment,
        private string $configuredEnvironment,
        private mixed $debug,
        private mixed $issuerOrigin,
        private mixed $consoleOrigin,
        private mixed $apiOrigin,
        private mixed $origins,
        private mixed $registration,
        private mixed $laboratoryFinalization,
    ) {}

    public function refusalReason(): ?string
    {
        return match (true) {
            $this->runtimeEnvironment !== 'staging' || $this->configuredEnvironment !== 'staging' => 'staging mode outside a staging environment',
            $this->debug !== false => 'staging with debug output',
            ! self::isPublicOrigin($this->issuerOrigin) || ! self::isPublicOrigin($this->consoleOrigin) => 'staging without public https origins',
            $this->issuerOrigin === $this->consoleOrigin => 'staging with the App and the Console on one origin',
            $this->apiOrigin !== null && $this->apiOrigin !== '' => 'staging with an API origin',
            ! is_string($this->origins) || explode(',', $this->origins) !== [$this->issuerOrigin, $this->consoleOrigin] => 'staging origins differ from the approved list',
            $this->registration !== 'closed' => 'staging with open registration',
            $this->laboratoryFinalization !== false => 'staging with laboratory finalization',
            default => null,
        };
    }

    private static function isPublicOrigin(mixed $origin): bool
    {
        return is_string($origin) && preg_match(self::ORIGIN, $origin) === 1 && preg_match('/\.(localhost|local|internal)\z/', $origin) !== 1;
    }
}
