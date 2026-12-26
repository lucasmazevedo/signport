<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\DomainRefused;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use App\Infrastructure\Engine\MonotonicDeadline;
use Illuminate\Database\Connection;

/**
 * What a selection says and what is kept of its answer (ADR-0022), the same whoever signs the authorization. Every
 * value comes from the Hub's own rows; of the certificate only the SHA-256 the Hub computes is kept.
 */
final readonly class SelectionSteps
{
    public function __construct(private Connection $database, private CertificateInspector $inspector) {}

    public function claims(SelectionBinding $binding): JsonObject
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

    /**
     * The certificate is described by the Engine between two decisions, never inside one. The chain is bounded,
     * checked and dropped.
     *
     * @param  array<mixed>  $chainDerBase64
     *
     * @throws DomainRefused
     * @throws CertificateRefused
     */
    public function receive(SelectionLedger $ledger, string $userId, string $requestId, string $jti, string $certificateDerBase64, array $chainDerBase64): void
    {
        CertificateInspector::chain($chainDerBase64);
        $fingerprint = CertificateInspector::fingerprint(CertificateInspector::der($certificateDerBase64));
        $ledger->preflight($userId, $requestId, $jti);
        // Refuses unless the Engine describes these very bytes; the description itself is not kept.
        $this->inspector->inspect($certificateDerBase64, new MonotonicDeadline(10.0));
        $ledger->accept($userId, $requestId, $jti, fn (SelectionBinding $binding): bool => $this->database->insert(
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
}
