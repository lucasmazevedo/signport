<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Infrastructure\Contracts\SchemaValidator;

/** The configured identity, validated and normalized (plan §13.1). The configuration is authoritative. */
final readonly class IdentityConfiguration
{
    private function __construct(
        public string $issuerOrigin,
        public string $displayName,
        public string $sourceCodeUrl,
        public Mode $environment,
    ) {}

    public static function validated(mixed $issuerOrigin, mixed $displayName, mixed $sourceCodeUrl, OperatingMode $operatingMode, SchemaValidator $schemas): self
    {
        $refusal = $operatingMode->capabilityRefusalReason(Capability::InstallationAndKeys);
        $environment = $operatingMode->mode();
        if ($refusal !== null || $environment === null) {
            throw new IdentityUnavailable($refusal ?? 'operating mode missing or unknown');
        }
        $origin = is_string($issuerOrigin) ? self::normalizedOrigin($issuerOrigin, $environment, $schemas) : null;
        if ($origin === null) {
            throw new IdentityUnavailable('SIGNPORT_ISSUER_ORIGIN is not a usable https origin');
        }
        if (! is_string($displayName) || trim($displayName) === '' || preg_match('//u', $displayName) !== 1
            || ! $schemas->accepts('common.schema.json#/$defs/ShortText', $displayName)) {
            throw new IdentityUnavailable('SIGNPORT_DISPLAY_NAME is missing or invalid');
        }
        if (! is_string($sourceCodeUrl) || ! $schemas->accepts('common.schema.json#/$defs/HttpsUrl', $sourceCodeUrl)) {
            throw new IdentityUnavailable('SIGNPORT_SOURCE_CODE_URL is not an https URL');
        }

        return new self($origin, $displayName, $sourceCodeUrl, $environment);
    }

    public function host(): string
    {
        return substr($this->issuerOrigin, strlen('https://'));
    }

    private static function normalizedOrigin(string $origin, Mode $environment, SchemaValidator $schemas): ?string
    {
        if (preg_match('#\Ahttps://([^/?\#@:\[\]\s]+)(:[0-9]+)?\z#u', $origin, $parts) !== 1) {
            return null;
        }
        $host = idn_to_ascii(
            $parts[1],
            IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ,
            INTL_IDNA_VARIANT_UTS46,
        );
        if ($host === false) {
            return null;
        }
        $local = preg_match('/(\A|\.)(localhost|[0-9]+|0x[0-9a-f]*)\z/', $host) === 1;
        if ($local && $environment !== Mode::Development && $environment !== Mode::Testing) {
            return null;
        }
        // The port, the explicit :443 and the trailing dot are refused by the canonical pattern.
        $normalized = 'https://'.$host.($parts[2] ?? '');

        return $schemas->accepts('common.schema.json#/$defs/HttpsOrigin', $normalized) ? $normalized : null;
    }
}
