<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\Dto\CreatePreparationRequest;
use App\Infrastructure\Engine\Dto\Fields;
use App\Infrastructure\Engine\StrictJsonSerializer;
use Illuminate\Contracts\Encryption\StringEncrypter;
use RuntimeException;
use Throwable;

/**
 * The certificate DER and the ordered chain DERs of a reservation (plan §18.2.1, R4-08): encrypted at rest with the
 * application key, and enough, with the stored identifiers, to rebuild the request byte for byte. Opening it checks the
 * result against the SHA-256 that was stored when the reservation was written, so a damaged or substituted record is
 * never sent.
 */
final readonly class RequestMaterial
{
    private const int MAX_BYTES = 262144;

    public function __construct(private StringEncrypter $encrypter) {}

    /**
     * @param  list<string>  $chainDerBase64
     * @return string the encrypted record (ASCII)
     */
    public function seal(string $certificateDerBase64, array $chainDerBase64): string
    {
        return $this->encrypter->encryptString(StrictJsonSerializer::object([
            'certificate_der_b64' => $certificateDerBase64,
            'chain_der_b64' => $chainDerBase64,
        ]));
    }

    /**
     * @param  array{document_version_id: string, storage_ref: string, document_sha256: string, policy: string, digest_algorithm: string, signature_algorithm: string, expires_at: string}  $fields
     *
     * @throws RuntimeException the record cannot be opened, is malformed or does not match its hash
     */
    public function request(string $sealed, array $fields, string $expectedBodySha256): CreatePreparationRequest
    {
        try {
            $plain = $this->encrypter->decryptString($sealed);
            $material = StrictJson::decode($plain, JsonProfile::generic(self::MAX_BYTES));
            if (! $material instanceof JsonObject) {
                throw new RuntimeException('request material is not an object');
            }
            $certificate = Fields::string($material, 'certificate_der_b64');
            $chain = Fields::strings($material, 'chain_der_b64');
            CertificateInspector::der($certificate);
            CertificateInspector::chain($chain);
        } catch (Throwable) {
            // Whatever the cause, the record is not sent; the cause is not reported (it could quote the material).
            throw new RuntimeException('request material is unusable');
        }
        $request = new CreatePreparationRequest(
            $fields['document_version_id'], $fields['storage_ref'], $fields['document_sha256'], $certificate, $chain,
            $fields['policy'], $fields['digest_algorithm'], $fields['signature_algorithm'], $fields['expires_at'],
        );
        if (! hash_equals($expectedBodySha256, $request->bodySha256())) {
            throw new RuntimeException('request material does not match its recorded hash');
        }

        return $request;
    }
}
