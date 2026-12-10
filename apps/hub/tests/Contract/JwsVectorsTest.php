<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\JwsIssuanceFailed;
use App\Infrastructure\Cryptography\Jws\JwsSigner;
use App\Infrastructure\Cryptography\Jws\JwsVerifier;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Tests\Support\Corpus;
use Tests\Support\Schemas;
use Tests\Support\Synthetic;

it('reaches the canonical verdict on every strict vector', function (): void {
    $vectors = Synthetic::vectors('authorization-jws-strict.vectors.json');
    $trust = Synthetic::trust($vectors);
    $seen = [];
    foreach ($vectors->get('cases') as $case) {
        $expected = $case->get('expect') === 'valid' ? 'valid' : $case->get('expect_detail');
        expect([$case->get('name'), Synthetic::verdict($case->get('jws'), $trust)])->toBe([$case->get('name'), $expected]);
        $seen[] = $case->get('expect');
    }
    expect(array_count_values($seen))->toBe(['valid' => 5, 'AUTHORIZATION_INVALID' => 29]);
});

// The P0 vectors also carry host semantics (time, trust, command binding) that belong to consumption (A6a);
// every case still has one stated outcome at this layer.
it('reaches the stated JWS-layer verdict on every P0 vector', function (): void {
    $expected = [
        'valid' => 'valid',
        'payload tampered after signing' => 'signature',
        'signed by untrusted key with trusted kid' => 'signature',
        'unknown kid' => 'unknown kid',
        'embedded attacker jwk header' => 'header schema',
        'alg none' => 'compact form',
        'HS256 with public key as secret (algorithm confusion)' => 'header schema',
        'generic JWT typ' => 'header schema',
        'expired' => 'valid',
        'not yet valid' => 'valid',
        'wrong audience' => 'claims schema',
        'ttl above host maximum' => 'valid',
        'untrusted issuer' => 'valid',
        'consent manifest hash mismatch' => 'valid',
        'consent shows a different document than claims' => 'valid',
        'duplicate claim member (parser differential)' => 'payload json',
        'duplicate claim via escaped member name' => 'payload json',
        'duplicate header member' => 'header decode',
        'ECDSA signature in ASN.1 DER instead of R||S' => 'signature encoding',
        'valid JWS, command digest differs' => 'valid',
        'valid JWS, command certificate differs' => 'valid',
        'valid JWS, sender origin differs' => 'valid',
    ];
    $vectors = Synthetic::vectors('authorization-jws.vectors.json');
    $trust = Synthetic::trust($vectors);
    $actual = [];
    foreach ($vectors->get('cases') as $case) {
        $actual[$case->get('name')] = Synthetic::verdict($case->get('jws'), $trust);
    }
    expect($actual)->toBe($expected);
});

it('reproduces the consent manifest hash with the production canonicalizer', function (string $name, bool $matches): void {
    $verified = (new JwsVerifier(Schemas::validator()))->verify(
        Synthetic::case('authorization-jws.vectors.json', $name)->get('jws'),
        Synthetic::trust(Synthetic::vectors('authorization-jws.vectors.json')),
    );
    expect(hash('sha256', Jcs::canonicalize($verified->claims->consent)) === $verified->claims->consentManifestSha256)->toBe($matches);
})->with([['valid', true], ['consent manifest hash mismatch', false]]);

it('hashes the decoded payload bytes and keeps one identity across alternative signatures', function (): void {
    $vectors = Synthetic::vectors('authorization-jws-strict.vectors.json');
    $verifier = new JwsVerifier(Schemas::validator());
    $identities = [];
    $tokens = [];
    foreach (array_slice($vectors->get('cases'), 0, 3) as $case) {
        $tokens[] = $jws = $case->get('jws');
        $verified = $verifier->verify($jws, Synthetic::trust($vectors));
        $payload = StrictBase64Url::decode(explode('.', $jws)[1]);
        expect($verified->claimsSha256())->toBe(hash('sha256', $payload))->not->toBe(hash('sha256', explode('.', $jws)[1]));
        $identities[] = [$verified->claims->jti, $verified->claimsSha256()];
    }
    expect(array_unique($tokens))->toHaveCount(3)->and(array_unique($identities, SORT_REGULAR))->toHaveCount(1);
});

describe('issuance', function (): void {
    beforeEach(function (): void {
        $this->key = Synthetic::key();
        $this->verifier = new JwsVerifier(Schemas::validator());
        $this->signer = new JwsSigner($this->verifier);
        $this->trust = fn (string $kid): ?Es256PublicKey => $kid === $this->key->kid ? $this->key->publicKey : null;
    });

    it('round-trips the claims into the DTO without coercion or renaming', function (): void {
        $claims = Synthetic::claims();
        $jws = $this->signer->sign($claims, $this->key);
        [$header, , $signature] = array_map(StrictBase64Url::decode(...), explode('.', $jws));
        $dto = $this->verifier->verify($jws, $this->trust)->claims;

        expect($header)->toBe('{"alg":"ES256","typ":"signport-local-authz+jwt","kid":"synthetic-test-key"}')
            ->and(strlen($signature))->toBe(64)
            ->and($dto->iat)->toBe($claims->get('iat'))->toBeInt()
            ->and($dto->nbf)->toBe($claims->get('nbf'))
            ->and($dto->exp)->toBe($claims->get('exp'))
            ->and($dto->jti)->toBe($claims->get('jti'))
            ->and($dto->documentVersionId)->toBe($claims->get('document')->get('version_id'))
            ->and($dto->signedAttributesDigestB64)->toBe($claims->get('signed_attributes_digest_b64'))
            ->and(Jcs::canonicalize($dto->consent))->toBe(Jcs::canonicalize($claims->get('consent')));
    });

    it('never emits a token its own profile refuses', function (array $changes, string $reason): void {
        try {
            $this->signer->sign(Synthetic::with(Synthetic::claims(), $changes), $this->key);
        } catch (JwsIssuanceFailed $e) {
            expect($e->reason->value)->toBe($reason);

            return;
        }
        throw new LogicException('issued');
    })->with([
        'float time' => [['exp' => 1790000000.0], 'payload json'],
        'unsafe integer' => [['exp' => 9007199254740992], 'payload json'],
        'string time' => [['exp' => '1790000000'], 'claims schema'],
        'wrong audience' => [['aud' => 'other'], 'claims schema'],
        'unknown claim' => [['scope' => 'all'], 'claims schema'],
        'oversize payload' => [['purpose' => str_repeat('a', 7000)], 'compact form'],
    ]);

    it('rejects claim values of the wrong type in every integer and string position', function (string $claim, mixed $value): void {
        expect(fn () => $this->signer->sign(Synthetic::with(Synthetic::claims(), [$claim => $value]), $this->key))->toThrow(JwsIssuanceFailed::class);
    })->with([['iat', null], ['nbf', true], ['iat', -1], ['jti', 5], ['document', []], ['consent', 'x']]);

    it('signs nothing for a kid outside the key profile', function (): void {
        expect(fn () => $this->signer->sign(Synthetic::claims(), Synthetic::key('bad kid!')))->toThrow(JwsIssuanceFailed::class);
    });

    it('answers every damaged token or damaged signed document with a refusal, never another error', function (): void {
        $jws = $this->signer->sign(Synthetic::claims(), $this->key);
        $corpus = new Corpus(11);
        [$header, $payload] = array_map(StrictBase64Url::decode(...), explode('.', $jws));
        $details = $this->key->pem();

        for ($i = 0; $i < 1500; $i++) {
            $damaged = $corpus->mutated($jws);
            expect(Synthetic::verdict($damaged, $this->trust) === 'valid')->toBe($damaged === $jws);

            // Properly signed, so the damage reaches the header and claims parsers and the schema validator.
            $parts = $i % 2 === 0 ? [$corpus->mutated($header), $payload] : [$header, $corpus->mutated($payload)];
            $input = implode('.', array_map(StrictBase64Url::encode(...), $parts));
            $signature = (new Sha256)->sign($input, InMemory::plainText($details));
            Synthetic::verdict($input.'.'.StrictBase64Url::encode($signature), $this->trust);
        }
    });

    it('verifies over the received bytes with the key bound to the kid', function (): void {
        $jws = $this->signer->sign(Synthetic::claims(), $this->key);
        $other = Synthetic::key();
        [$header, $payload, $signature] = explode('.', $jws);
        $reencoded = StrictBase64Url::encode(str_replace(',', ', ', StrictBase64Url::decode($payload)));

        expect(Synthetic::verdict($jws, $this->trust))->toBe('valid')
            ->and(Synthetic::verdict($jws, fn () => $other->publicKey))->toBe('signature')
            ->and(Synthetic::verdict($jws, fn () => null))->toBe('unknown kid')
            ->and(Synthetic::verdict($jws, fn () => Synthetic::key('another')->publicKey))->toBe('unknown kid')
            ->and(Synthetic::verdict("$header.$reencoded.$signature", $this->trust))->toBe('signature')
            ->and(Synthetic::verdict("$header.$payload.".StrictBase64Url::encode(str_repeat("\0", 64)), $this->trust))->toBe('signature')
            ->and(Synthetic::verdict("$header.$payload.".StrictBase64Url::encode(substr(StrictBase64Url::decode($signature), 0, 63)), $this->trust))->toBe('signature encoding')
            ->and(Synthetic::verdict("$jws\n", $this->trust))->toBe('compact form')
            ->and(Synthetic::verdict("$jws.", $this->trust))->toBe('compact form')
            ->and(Synthetic::verdict("$header..$signature", $this->trust))->toBe('compact form')
            ->and(Synthetic::verdict(str_repeat('a', 8193), $this->trust))->toBe('compact form')
            ->and(Synthetic::verdict('a.b.c', $this->trust))->toBe('compact form');
    });
});

it('trusts only P-256 public keys', function (): void {
    expect(fn () => Synthetic::key('k', 'secp256k1'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Synthetic::key('k', 'secp384r1'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Es256PublicKey::fromPem('not a key', 'k'))->toThrow(InvalidArgumentException::class);
});

it('refuses a JWK outside the closed profile', function (array $changes): void {
    $jwk = Synthetic::vectors('authorization-jws.vectors.json')->get('trust')->get('jwks')->get('keys')[0];
    expect(fn () => Es256PublicKey::fromJwk(Synthetic::with($jwk, $changes), Schemas::validator()))->toThrow(InvalidArgumentException::class);
})->with([
    'private member' => [['d' => 'AAAA']], 'wrong curve' => [['crv' => 'secp256k1']], 'wrong type' => [['kty' => 'RSA']],
    'wrong algorithm' => [['alg' => 'HS256']], 'extra member' => [['x5c' => []]],
    'point off the curve' => [['y' => str_repeat('A', 43)]], 'short coordinate' => [['x' => 'AAAA']],
    'padded coordinate' => [['x' => str_repeat('A', 43).'=']],
]);

it('validates JSON values without losing their shape', function (): void {
    $schemas = Schemas::validator();
    $header = ['alg' => 'ES256', 'typ' => 'signport-local-authz+jwt', 'kid' => 'k1'];

    expect($schemas->accepts('authorization/jws-header.schema.json', JsonObject::fromMap($header)))->toBeTrue()
        ->and($schemas->accepts('authorization/jws-header.schema.json', array_values($header)))->toBeFalse()
        ->and($schemas->accepts('authorization/jws-header.schema.json', JsonObject::fromMap($header + ["\0a" => 1])))->toBeFalse()
        ->and($schemas->accepts('authorization/jws-header.schema.json', JsonObject::fromMap($header + ['' => 1])))->toBeFalse()
        ->and(fn () => $schemas->accepts('unknown.schema.json', 1))->toThrow(Exception::class);
});
