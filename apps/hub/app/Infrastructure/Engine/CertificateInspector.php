<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use App\Infrastructure\Engine\Dto\CertificateInfo;

/**
 * Certificate inspection (plan §16.2): the Hub never parses untrusted certificate DER in PHP. It checks the envelope it
 * can check without parsing X.509 (standard padded Base64 that round-trips, a DER SEQUENCE whose declared length is
 * exactly the data, a size bound), has the Engine describe the certificate, and then binds the answer to the question by
 * comparing the SHA-256 the Engine reports with the SHA-256 the Hub computed over the same bytes.
 *
 * The result is a description. It is not a trust decision, not an eligibility decision and not proof that the holder
 * may sign: chain, revocation and policy evaluation are not part of this component.
 */
final readonly class CertificateInspector
{
    /** DerBase64 allows 16384 Base64 characters, that is 12288 DER bytes (common.schema.json). */
    public const int MAX_DER_BYTES = 12288;

    public const int MAX_CHAIN = 10;

    public function __construct(private EngineClient $client) {}

    /** @throws CertificateRefused */
    public static function der(string $base64): string
    {
        if ($base64 === '' || strlen($base64) > 16384 || strlen($base64) % 4 !== 0
            || preg_match('#^[A-Za-z0-9+/]+={0,2}$#D', $base64) !== 1) {
            throw new CertificateRefused('malformed_base64');
        }
        $der = base64_decode($base64, true);
        // Round trip: rejects non-zero padding bits and every other spelling of the same bytes.
        if ($der === false || base64_encode($der) !== $base64) {
            throw new CertificateRefused('malformed_base64');
        }
        if (strlen($der) < 4 || strlen($der) > self::MAX_DER_BYTES || $der[0] !== "\x30") {
            throw new CertificateRefused('not_a_der_sequence');
        }
        if (self::declaredLength($der) !== strlen($der)) {
            throw new CertificateRefused('not_a_der_sequence');
        }

        return $der;
    }

    /**
     * @param  array<mixed>  $chainBase64
     * @return list<string> the DER of each element, in order
     */
    public static function chain(array $chainBase64): array
    {
        if (! array_is_list($chainBase64) || count($chainBase64) > self::MAX_CHAIN) {
            throw new CertificateRefused('malformed_chain');
        }
        $out = [];
        foreach ($chainBase64 as $item) {
            $out[] = self::der(is_string($item) ? $item : '');
        }

        return $out;
    }

    public static function fingerprint(string $der): string
    {
        return hash('sha256', $der);
    }

    /** @throws CertificateRefused */
    public function inspect(string $certificateDerBase64, MonotonicDeadline $deadline): CertificateInfo
    {
        $der = self::der($certificateDerBase64);
        try {
            $reply = $this->client->inspectCertificate($certificateDerBase64, $deadline);
        } catch (TransportFailure) {
            throw new CertificateRefused('engine_unavailable');
        }
        if ($reply->kind === ReplyKind::Rejected) {
            throw new CertificateRefused($reply->status === 422 ? 'engine_rejected' : 'engine_unavailable');
        }
        $info = $reply->value;
        if (! $reply->succeeded() || ! $info instanceof CertificateInfo) {
            throw new CertificateRefused('invalid_engine_response');
        }
        if (! hash_equals(self::fingerprint($der), $info->certificateSha256)) {
            throw new CertificateRefused('fingerprint_mismatch');
        }

        return $info;
    }

    /** Total length (header and content) that the outer DER header declares, or -1 if it is not well formed. */
    private static function declaredLength(string $der): int
    {
        $first = ord($der[1]);
        if ($first < 0x80) {
            return 2 + $first;
        }
        $count = $first & 0x7F;
        if ($count < 1 || $count > 3 || strlen($der) < 2 + $count) {
            return -1;
        }
        $length = 0;
        for ($i = 0; $i < $count; $i++) {
            $length = ($length << 8) | ord($der[2 + $i]);
        }
        // DER: the shortest form of the length is the only form.
        if ($length < 0x80 || ($count > 1 && ord($der[2]) === 0)) {
            return -1;
        }

        return 2 + $count + $length;
    }
}
