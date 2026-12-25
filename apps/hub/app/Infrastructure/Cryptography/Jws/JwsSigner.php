<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Json\JsonObject;
use InvalidArgumentException;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use stdClass;

/**
 * Issues compact ES256 tokens and returns only what the strict verifier accepts: the result is verified before it
 * leaves, so a claim set outside the profile (size, number form, schema) is refused at issuance, not at use.
 */
final readonly class JwsSigner
{
    public function __construct(private JwsVerifier $verifier) {}

    public function sign(JsonObject $claims, Es256PrivateKey $key): string
    {
        $header = self::encode(JsonObject::fromMap(['alg' => 'ES256', 'typ' => 'signport-local-authz+jwt', 'kid' => $key->kid]));
        $signingInput = StrictBase64Url::encode($header).'.'.StrictBase64Url::encode(self::encode($claims));
        $pem = $key->pem();
        if ($pem === '') {
            throw new InvalidArgumentException('empty signing key');
        }
        $compact = $signingInput.'.'.StrictBase64Url::encode((new Sha256)->sign($signingInput, InMemory::plainText($pem)));

        try {
            $this->verifier->verify($compact, fn (string $kid): ?Es256PublicKey => $kid === $key->kid ? $key->publicKey : null);
        } catch (JwsRejected $refused) {
            throw new JwsIssuanceFailed($refused->reason);
        }

        return $compact;
    }

    /** @internal the token encoding shared by the typed signers */
    public static function encode(JsonObject $value): string
    {
        // PRESERVE_ZERO_FRACTION keeps a float visibly a float, so the strict profile refuses it.
        return json_encode(self::plain($value), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION);
    }

    private static function plain(mixed $value): mixed
    {
        if ($value instanceof JsonObject) {
            $object = new stdClass;
            foreach ($value->members() as [$name, $member]) {
                if (str_starts_with($name, "\0")) {
                    throw new InvalidArgumentException('unrepresentable member name');
                }
                $object->{$name} = self::plain($member);
            }

            return $object;
        }

        return is_array($value) ? array_map(self::plain(...), $value) : $value;
    }
}
