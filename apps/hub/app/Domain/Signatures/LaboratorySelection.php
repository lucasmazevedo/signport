<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\SelectionJwsSigner;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Connection;

/**
 * The selection of ADR-0022 composed for the laboratory alone, with synthetic material: it exists only in testing mode,
 * signs with a key it generates and never stores (never the key of the installation), and is registered nowhere. It
 * proves no possession of a key and no holder policy (H-1), and it starts no preparation and no signature.
 */
final readonly class LaboratorySelection
{
    private SelectionLedger $ledger;

    private Es256PrivateKey $key;

    private SelectionSteps $steps;

    public function __construct(
        Connection $database,
        InstallationIdentity $identity,
        OperatingMode $operatingMode,
        TenantContext $tenancy,
        Repository $configuration,
        private SelectionJwsSigner $signer,
        CertificateInspector $inspector,
        AuditRecorder $audit,
    ) {
        if ($operatingMode->mode() !== Mode::Testing || $operatingMode->modeRefusalReason() !== null) {
            throw DomainRefused::unavailable('this selection exists in the laboratory only');
        }
        $console = $configuration->get('signport.console_origin');
        $this->ledger = new SelectionLedger($database, $identity, $operatingMode, $tenancy, is_string($console) ? $console : null, $audit);
        $this->steps = new SelectionSteps($database, $inspector);
        $this->key = Es256PrivateKey::generate('lab-selection-'.bin2hex(random_bytes(8)));
    }

    public function publicKey(): Es256PublicKey
    {
        return $this->key->publicKey;
    }

    /**
     * @return string the compact selection authorization, returned only after its record committed
     *
     * @throws DomainRefused
     */
    public function issue(string $userId, string $requestId): string
    {
        return $this->ledger->issue($userId, $requestId, fn (SelectionBinding $binding): string => $this->signer->sign($this->steps->claims($binding), $this->key));
    }

    /**
     * @param  array<mixed>  $chainDerBase64
     *
     * @throws DomainRefused
     * @throws CertificateRefused
     */
    public function receive(string $userId, string $requestId, string $jti, string $certificateDerBase64, array $chainDerBase64): void
    {
        $this->steps->receive($this->ledger, $userId, $requestId, $jti, $certificateDerBase64, $chainDerBase64);
    }

    public static function title(string $label): string
    {
        return SelectionSteps::title($label);
    }
}
