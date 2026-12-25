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

/** Issues selection tokens only, and returns only what the selection verifier accepts. */
final readonly class SelectionJwsSigner
{
    public function __construct(private SelectionJwsVerifier $verifier) {}

    public function sign(JsonObject $claims, Es256PrivateKey $key): string
    {
        $header = JwsSigner::encode(JsonObject::fromMap(['alg' => 'ES256', 'typ' => 'signport-local-selection+jwt', 'kid' => $key->kid]));
        $signingInput = StrictBase64Url::encode($header).'.'.StrictBase64Url::encode(JwsSigner::encode($claims));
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
}
