<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\DomainRefused;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\SelectionJwsSigner;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use App\Infrastructure\Engine\MonotonicDeadline;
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

    public function __construct(
        private Connection $database,
        InstallationIdentity $identity,
        OperatingMode $operatingMode,
        TenantContext $tenancy,
        Repository $configuration,
        private SelectionJwsSigner $signer,
        private CertificateInspector $inspector,
    ) {
        if ($operatingMode->mode() !== Mode::Testing || $operatingMode->modeRefusalReason() !== null) {
            throw DomainRefused::unavailable('this selection exists in the laboratory only');
        }
        $console = $configuration->get('signport.console_origin');
        $this->ledger = new SelectionLedger($database, $identity, $operatingMode, $tenancy, is_string($console) ? $console : null);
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
        return $this->ledger->issue($userId, $requestId, fn (SelectionBinding $binding): string => $this->signer->sign($this->claims($binding), $this->key));
    }

    /**
     * The certificate is described by the Engine between two decisions, never inside one. Only the SHA-256 the Hub
     * computes over the leaf is kept; the chain is bounded, checked and dropped.
     *
     * @param  array<mixed>  $chainDerBase64
     *
     * @throws DomainRefused
     * @throws CertificateRefused
     */
    public function receive(string $userId, string $requestId, string $jti, string $certificateDerBase64, array $chainDerBase64): void
    {
        CertificateInspector::chain($chainDerBase64);
        $fingerprint = CertificateInspector::fingerprint(CertificateInspector::der($certificateDerBase64));
        $this->ledger->preflight($userId, $requestId, $jti);
        // Refuses unless the Engine describes these very bytes; the description itself is not kept.
        $this->inspector->inspect($certificateDerBase64, new MonotonicDeadline(10.0));
        $this->ledger->accept($userId, $requestId, $jti, fn (SelectionBinding $binding): bool => $this->database->insert(
            'INSERT INTO selection_receipts (jti, tenant_id, signing_request_id, certificate_sha256) VALUES (?, ?, ?, ?)',
            [$binding->jti, $binding->tenantId, $binding->requestId, $fingerprint],
        ));
    }

    /** Display text of the native window: one line, no control or format (bidirectional, zero-width) characters. */
    public static function title(string $label): string
    {
        $visible = (string) preg_replace('/\p{Cf}+/u', '', $label);
        $line = trim((string) preg_replace('/[\p{Cc}\p{Z}]+/u', ' ', $visible));

        return $line === '' ? 'Documento' : rtrim(mb_substr($line, 0, 200, 'UTF-8'));
    }

    private function claims(SelectionBinding $binding): JsonObject
    {
        $label = Row::of($this->database->selectOne(
            'SELECT display_label FROM documents WHERE tenant_id = ? AND id = ?',
            [$binding->tenantId, $binding->documentId],
        ) ?? throw DomainRefused::notFound())->string('display_label');

        return JsonObject::fromMap([
            'iss' => $binding->origin,
            'aud' => 'org.signport.nativehost',
            'iat' => $binding->issuedAt,
            'nbf' => $binding->issuedAt,
            'exp' => $binding->expiresAt,
            'jti' => $binding->jti,
            'instance_id' => $binding->instanceId,
            'transaction_id' => $binding->requestId,
            'document' => JsonObject::fromMap(['document_id' => $binding->documentId, 'version_id' => $binding->documentVersionId]),
            'origin' => $binding->origin,
            'purpose' => 'select-signing-certificate',
            'disclosure' => 'leaf-and-intermediates',
            'key_policy' => JsonObject::fromMap(['digest_algorithms' => ['SHA-256'], 'signature_algorithms' => ['RSA_PKCS1_V1_5']]),
            'consent' => JsonObject::fromMap(['document_title' => self::title($label), 'locale' => 'pt-BR']),
        ]);
    }
}
