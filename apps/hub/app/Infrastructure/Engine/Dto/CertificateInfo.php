<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

/**
 * What the Engine reports about a certificate (POST /v1/certificates/inspect). It is a description, not a trust
 * decision: nothing here says the certificate is valid, trusted or eligible to sign. The holder's CPF is sensitive
 * personal data and is kept out of every debug dump and string form.
 */
final readonly class CertificateInfo
{
    /** @param  list<string>  $keyUsage */
    public function __construct(
        public string $certificateSha256,
        public string $subject,
        public string $issuer,
        public string $serialNumberHex,
        public string $notBefore,
        public string $notAfter,
        public string $keyAlgorithm,
        public int $keySizeBits,
        public array $keyUsage,
        private ?string $holderCpf,
    ) {}

    public static function fromValidated(JsonObject $body): self
    {
        $key = Fields::object($body, 'key');

        return new self(
            Fields::string($body, 'certificate_sha256'),
            Fields::string($body, 'subject'),
            Fields::string($body, 'issuer'),
            Fields::string($body, 'serial_number_hex'),
            Fields::string($body, 'not_before'),
            Fields::string($body, 'not_after'),
            Fields::string($key, 'algorithm'),
            Fields::int($key, 'size_bits'),
            Fields::strings($body, 'key_usage'),
            $body->has('icp_brasil_holder_cpf') ? Fields::string($body, 'icp_brasil_holder_cpf') : null,
        );
    }

    public function hasHolderCpf(): bool
    {
        return $this->holderCpf !== null;
    }

    /** Deliberate access, for the one caller that stores it encrypted (SPEC §6); never log the result. */
    public function holderCpf(): ?string
    {
        return $this->holderCpf;
    }

    public function __debugInfo(): array
    {
        return ['certificate_sha256' => $this->certificateSha256, 'key' => $this->keyAlgorithm.'/'.$this->keySizeBits];
    }
}
