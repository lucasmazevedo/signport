<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\Capability;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Cryptography\Jws\SelectionJwsSigner;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Connection;

/**
 * The selection of ADR-0022 for the signer's own page, signed with the key of the installation, so that the Desktop can
 * verify it against what it trusts. Development, testing and staging only, with synthetic material, and only when switched on:
 * no holder policy (H-1) is applied, so it is closed everywhere else. It starts no preparation and no signature.
 */
final readonly class BrowserSelection
{
    public function __construct(
        private Connection $database,
        private InstallationIdentity $identity,
        private OperatingMode $operatingMode,
        private TenantContext $tenancy,
        private Repository $configuration,
        private SigningKeyring $keys,
        private SelectionJwsSigner $signer,
        private CertificateInspector $inspector,
        private AuditRecorder $audit,
        private SelectionInvalidation $invalidation,
    ) {}

    /**
     * @return array{authorization: string, jti: string} returned only after the record committed
     *
     * @throws DomainRefused
     */
    public function issue(string $userId, string $requestId): array
    {
        $steps = $this->steps();

        return $this->ledger()->issue(
            $userId,
            $requestId,
            fn (SelectionBinding $binding, ?Es256PrivateKey $key): array => [
                'authorization' => $this->signer->sign($steps->claims($binding), $key ?? throw DomainRefused::unavailable('no signing key was locked')),
                'jti' => $binding->jti,
            ],
        );
    }

    /**
     * @param  array<mixed>  $chainDerBase64
     *
     * @throws DomainRefused
     * @throws CertificateRefused
     */
    public function receive(string $userId, string $requestId, string $jti, string $certificateDerBase64, array $chainDerBase64): void
    {
        $this->steps()->receive($this->ledger(), $userId, $requestId, $jti, $certificateDerBase64, $chainDerBase64);
    }

    /** @throws DomainRefused */
    public function accepted(string $userId, string $requestId): bool
    {
        return $this->ledger()->accepted($userId, $requestId);
    }

    /**
     * The jti of the accepted selection, for its own signer: what a withdrawal names.
     *
     * @throws DomainRefused
     */
    public function acceptedJti(string $userId, string $requestId): ?string
    {
        if (! $this->ledger()->accepted($userId, $requestId)) {
            return null;
        }
        $found = $this->database->selectOne("SELECT jti FROM selection_authorizations WHERE signing_request_id = ? AND status = 'accepted'", [$requestId]);

        return $found === null ? null : Row::of($found)->string('jti');
    }

    /** @throws DomainRefused */
    public function withdraw(string $userId, string $requestId, string $jti): void
    {
        self::requireOpen($this->configuration, $this->operatingMode);
        $this->invalidation->withdraw($userId, $requestId, $jti);
    }

    /**
     * Refuses as "not found" wherever the selection is not switched on: the routes then say nothing about it. Static, so
     * that asking it builds nothing else (the Engine client refuses to exist in some of the modes that are closed here).
     *
     * @throws DomainRefused
     */
    public static function requireOpen(Repository $configuration, OperatingMode $operatingMode): void
    {
        if ($configuration->get('signport.browser_selection') !== true
            || ! in_array($operatingMode->mode(), [Mode::Development, Mode::Testing, Mode::Staging], true)
            || $operatingMode->capabilityRefusalReason(Capability::CertificateSelection) !== null) {
            throw DomainRefused::notFound();
        }
    }

    /** Whether the signer page may offer the selection. The routes decide again on their own. */
    public static function isOpen(Repository $configuration, OperatingMode $operatingMode): bool
    {
        try {
            self::requireOpen($configuration, $operatingMode);
        } catch (DomainRefused) {
            return false;
        }

        return true;
    }

    private function ledger(): SelectionLedger
    {
        self::requireOpen($this->configuration, $this->operatingMode);
        $console = $this->configuration->get('signport.console_origin');

        return new SelectionLedger($this->database, $this->identity, $this->operatingMode, $this->tenancy, is_string($console) ? $console : null,
            $this->audit, $this->keys);
    }

    private function steps(): SelectionSteps
    {
        return new SelectionSteps($this->database, $this->inspector);
    }
}
