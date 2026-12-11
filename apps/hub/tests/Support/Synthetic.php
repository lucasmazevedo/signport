<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Infrastructure\Cryptography\Jws\JwsVerifier;
use Closure;
use RuntimeException;

/** Canonical vectors, and ephemeral synthetic keys that exist only for the duration of a test. */
final class Synthetic
{
    public static function vectors(string $name): JsonObject
    {
        $value = StrictJson::decode(
            (string) file_get_contents(Schemas::protocolPath('fixtures/v1/crypto/'.$name)),
            JsonProfile::generic(1 << 22),
        );

        return $value instanceof JsonObject ? $value : throw new RuntimeException('vector file is not an object');
    }

    /** @return Closure(string): ?Es256PublicKey the trust store of a vector file */
    public static function trust(JsonObject $vectors): Closure
    {
        $keys = [];
        foreach ($vectors->get('trust')->get('jwks')->get('keys') as $jwk) {
            $key = Es256PublicKey::fromJwk($jwk, Schemas::validator());
            $keys[$key->kid] = $key;
        }

        return fn (string $kid): ?Es256PublicKey => $keys[$kid] ?? null;
    }

    public static function case(string $file, string $name): JsonObject
    {
        foreach (self::vectors($file)->get('cases') as $case) {
            if ($case->get('name') === $name) {
                return $case;
            }
        }
        throw new RuntimeException('no such vector: '.$name);
    }

    /** Claims of the canonical valid P0 vector, as signed. */
    public static function claims(): JsonObject
    {
        $payload = explode('.', self::case('authorization-jws.vectors.json', 'valid')->get('jws'))[1];

        return StrictJson::decode((string) base64_decode(strtr($payload, '-_', '+/')), JsonProfile::authorization());
    }

    /** @param array<string, mixed> $changes replaces or adds top-level members */
    public static function with(JsonObject $object, array $changes): JsonObject
    {
        $members = [];
        foreach ($object->members() as [$name, $value]) {
            $members[$name] = array_key_exists($name, $changes) ? $changes[$name] : $value;
        }

        return JsonObject::fromMap($members + $changes);
    }

    public static function key(string $kid = 'synthetic-test-key', string $curve = 'prime256v1'): Es256PrivateKey
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
        if ($key === false || ! openssl_pkey_export($key, $pem)) {
            throw new RuntimeException('cannot generate a test key');
        }

        return Es256PrivateKey::fromPem($pem, $kid);
    }

    /** The stable refusal reason, or "valid". */
    public static function verdict(string $jws, Closure $trust): string
    {
        try {
            (new JwsVerifier(Schemas::validator()))->verify($jws, $trust);

            return 'valid';
        } catch (JwsRejected $refused) {
            return $refused->reason->value;
        }
    }

    public static function uuid(int $n): string
    {
        return sprintf('01936f3c-0000-7000-8000-%012x', $n);
    }
}
