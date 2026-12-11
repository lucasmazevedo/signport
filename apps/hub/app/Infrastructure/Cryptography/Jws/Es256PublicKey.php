<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use InvalidArgumentException;

/** A trusted P-256 verification key. Any other key type or curve is refused at construction. */
final readonly class Es256PublicKey
{
    /** SubjectPublicKeyInfo prefix of an uncompressed P-256 point (RFC 5480). */
    private const string SPKI_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';

    private function __construct(public string $kid, public string $pem) {}

    /** A JWKS entry validated as a whole against the closed EcPublicJwk schema, private members included. */
    public static function fromJwk(JsonObject $jwk, SchemaValidator $schemas): self
    {
        $kid = $jwk->get('kid');
        $x = $jwk->get('x');
        $y = $jwk->get('y');
        if (! $schemas->accepts('authorization/jwks.schema.json#/$defs/EcPublicJwk', $jwk)
            || ! is_string($kid) || ! is_string($x) || ! is_string($y)) {
            throw new InvalidArgumentException('not an ES256 public JWK');
        }
        $point = [StrictBase64Url::decode($x), StrictBase64Url::decode($y)];
        if (strlen($point[0]) !== 32 || strlen($point[1]) !== 32) {
            throw new InvalidArgumentException('coordinates must be 32 bytes');
        }
        $der = (string) hex2bin(self::SPKI_PREFIX)."\x04".$point[0].$point[1];

        return self::fromPem("-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END PUBLIC KEY-----\n", $kid);
    }

    public static function fromPem(string $pem, string $kid): self
    {
        $key = openssl_pkey_get_public($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        // OpenSSL rejects points off the curve; secp256k1 also takes 64-byte signatures, so name the curve.
        if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_EC || ! isset($details['ec']) || ! is_array($details['ec'])
            || ($details['ec']['curve_name'] ?? null) !== 'prime256v1' || ! is_string($details['key'])) {
            throw new InvalidArgumentException('not a P-256 public key');
        }

        return new self($kid, $details['key']);
    }

    /** The public JWK members that identify the key (RFC 7517), with fixed-width coordinates. */
    public function toJwk(): JsonObject
    {
        $key = openssl_pkey_get_public($this->pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        $ec = $details === false ? null : ($details['ec'] ?? null);
        if (! is_array($ec) || ! is_string($ec['x'] ?? null) || ! is_string($ec['y'] ?? null)) {
            throw new InvalidArgumentException('not a P-256 public key');
        }
        // OpenSSL returns the coordinates as integers, without leading zeros.
        $coordinate = static fn (string $bytes): string => StrictBase64Url::encode(str_pad($bytes, 32, "\0", STR_PAD_LEFT));

        return JsonObject::fromMap([
            'kty' => 'EC', 'crv' => 'P-256', 'x' => $coordinate($ec['x']), 'y' => $coordinate($ec['y']),
            'kid' => $this->kid, 'use' => 'sig', 'alg' => 'ES256',
        ]);
    }

    /** RFC 7638. */
    public function thumbprint(): string
    {
        $jwk = $this->toJwk();
        $required = JsonObject::fromMap(['crv' => 'P-256', 'kty' => 'EC', 'x' => $jwk->get('x'), 'y' => $jwk->get('y')]);

        return StrictBase64Url::encode(hash('sha256', Jcs::canonicalize($required), true));
    }
}
