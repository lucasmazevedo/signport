<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\JwsIssuanceFailed;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Infrastructure\Cryptography\Jws\JwsSigner;
use App\Infrastructure\Cryptography\Jws\JwsVerifier;
use App\Infrastructure\Cryptography\Jws\SelectionJwsSigner;
use App\Infrastructure\Cryptography\Jws\SelectionJwsVerifier;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Tests\Support\Schemas;
use Tests\Support\Synthetic;

const SEL_HEADER = '{"alg":"ES256","typ":"signport-local-selection+jwt","kid":"synthetic-test-key"}';

function selFixture(string $name): stdClass
{
    return json_decode((string) file_get_contents(Schemas::protocolPath("fixtures/v1/authorization/$name")), false, 64, JSON_THROW_ON_ERROR);
}

function selJson(mixed $value): string
{
    return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
}

/** The canonical valid claims of the protocol fixture, with top-level changes. */
function selClaims(array $changes = []): JsonObject
{
    $claims = StrictJson::decode(selJson(selFixture('selection-claims.cases.json')->valid[0]->data), JsonProfile::authorization());

    return Synthetic::with($claims, $changes);
}

/** Applies the object-member patches of a fixture case to a copy of its base. */
function selPatched(stdClass $base, array $patch): string
{
    $data = json_decode(selJson($base), false, 64, JSON_THROW_ON_ERROR);
    foreach ($patch as $operation) {
        $names = explode('/', substr($operation->path, 1));
        $last = array_pop($names);
        $node = $data;
        foreach ($names as $name) {
            $node = $node->{$name};
        }
        if ($operation->op === 'remove') {
            unset($node->{$last});
        } else {
            $node->{$last} = $operation->value;
        }
    }

    return selJson($data);
}

/** A correctly signed token over any header and payload bytes. */
function selForge(string $header, string $payload, Es256PrivateKey $key): string
{
    $input = StrictBase64Url::encode($header).'.'.StrictBase64Url::encode($payload);

    return $input.'.'.StrictBase64Url::encode((new Sha256)->sign($input, InMemory::plainText($key->pem())));
}

function selVerdict(string $jws, Closure $trust, bool $signing = false): string
{
    $verifier = $signing ? new JwsVerifier(Schemas::validator()) : new SelectionJwsVerifier(Schemas::validator());
    try {
        $verifier->verify($jws, $trust);

        return 'valid';
    } catch (JwsRejected $refused) {
        return $refused->reason->value;
    }
}

beforeEach(function (): void {
    $this->key = Synthetic::key();
    $this->trust = fn (string $kid): ?Es256PublicKey => $kid === $this->key->kid ? $this->key->publicKey : null;
    $this->signer = new SelectionJwsSigner(new SelectionJwsVerifier(Schemas::validator()));
});

it('round-trips a selection authorization without coercion or renaming', function (): void {
    $jws = $this->signer->sign(selClaims(), $this->key);
    $verified = (new SelectionJwsVerifier(Schemas::validator()))->verify($jws, $this->trust);
    $claims = $verified->claims;

    expect(StrictBase64Url::decode(explode('.', $jws)[0]))->toBe(SEL_HEADER)
        ->and($verified->kid)->toBe('synthetic-test-key')
        ->and([$claims->iat, $claims->nbf, $claims->exp])->toBe([1795780800, 1795780800, 1795780920])
        ->and($claims->origin)->toBe($claims->iss)
        ->and($claims->purpose)->toBe('select-signing-certificate')
        ->and($claims->disclosure)->toBe('leaf-and-intermediates')
        ->and($claims->transactionId)->toBe(selClaims()->get('transaction_id'))
        ->and($claims->documentVersionId)->toBe(selClaims()->get('document')->get('version_id'))
        ->and($claims->digestAlgorithms)->toBe(['SHA-256'])
        ->and($claims->signatureAlgorithms)->toBe(['RSA_PKCS1_V1_5'])
        ->and($claims->documentTitle)->toBe('Contrato sintetico');
});

it('never accepts one kind of authorization as the other', function (): void {
    $selection = $this->signer->sign(selClaims(), $this->key);
    $signing = (new JwsSigner(new JwsVerifier(Schemas::validator())))->sign(Synthetic::claims(), $this->key);
    $signingHeader = str_replace('local-selection', 'local-authz', SEL_HEADER);
    [, $payload, $signature] = explode('.', $selection);

    expect(selVerdict($selection, $this->trust))->toBe('valid')
        ->and(selVerdict($signing, $this->trust, signing: true))->toBe('valid')
        ->and(selVerdict($signing, $this->trust))->toBe('header schema')
        ->and(selVerdict($selection, $this->trust, signing: true))->toBe('header schema')
        // The type alone does not carry the other claims in, in either direction.
        ->and(selVerdict(selForge(SEL_HEADER, StrictBase64Url::decode(explode('.', $signing)[1]), $this->key), $this->trust))->toBe('claims schema')
        ->and(selVerdict(selForge($signingHeader, StrictBase64Url::decode($payload), $this->key), $this->trust, signing: true))->toBe('claims schema')
        // A relabelled header breaks the signature.
        ->and(selVerdict(StrictBase64Url::encode($signingHeader).".$payload.$signature", $this->trust, signing: true))->toBe('signature')
        ->and(fn () => $this->signer->sign(Synthetic::claims(), $this->key))->toThrow(JwsIssuanceFailed::class)
        ->and(fn () => (new JwsSigner(new JwsVerifier(Schemas::validator())))->sign(selClaims(), $this->key))->toThrow(JwsIssuanceFailed::class);
});

it('refuses every invalid claim set of the protocol fixture, correctly signed', function (): void {
    $fixture = selFixture('selection-claims.cases.json');
    foreach ($fixture->invalid as $case) {
        $jws = selForge(SEL_HEADER, selPatched($fixture->valid[$case->base]->data, $case->patch), $this->key);
        expect(selVerdict($jws, $this->trust))->toBeIn(['claims schema', 'payload json'], $case->name);
    }
    expect(count($fixture->invalid))->toBeGreaterThan(30);
});

it('refuses every invalid header of the protocol fixture, correctly signed', function (): void {
    $fixture = selFixture('selection-jws-header.cases.json');
    $payload = selJson(selFixture('selection-claims.cases.json')->valid[0]->data);
    foreach ($fixture->invalid as $case) {
        $jws = selForge(selPatched($fixture->valid[$case->base]->data, $case->patch), $payload, $this->key);
        expect(selVerdict($jws, $this->trust))->toBe('header schema', $case->name);
    }
});

it('closes the nested claims too', function (string $claim, array $value): void {
    $nested = StrictJson::decode(selJson($value), JsonProfile::authorization());

    expect(fn () => $this->signer->sign(selClaims([$claim => $nested]), $this->key))->toThrow(JwsIssuanceFailed::class);
})->with([
    'document' => ['document', ['document_id' => '01936f3c-0000-7000-8000-000000000005', 'version_id' => '01936f3c-0000-7000-8000-000000000006', 'document_sha256' => 'x']],
    'key policy' => ['key_policy', ['digest_algorithms' => ['SHA-256'], 'signature_algorithms' => ['RSA_PKCS1_V1_5'], 'certificate_sha256' => 'x']],
]);

it('refuses damaged, forged and ambiguous tokens', function (): void {
    $jws = $this->signer->sign(selClaims(), $this->key);
    [$header, $payload, $signature] = explode('.', $jws);
    $bytes = StrictBase64Url::decode($payload);
    $tampered = StrictBase64Url::encode(str_replace('Contrato', 'Contraro', $bytes));
    $zero = StrictBase64Url::encode(str_repeat("\0", 64));
    $short = StrictBase64Url::encode(substr(StrictBase64Url::decode($signature), 0, 63));
    $other = Synthetic::key();
    $duplicateClaim = '{"aud":"org.signport.nativehost",'.substr($bytes, 1);
    $duplicateHeader = '{"alg":"ES256",'.substr(SEL_HEADER, 1);

    expect(selVerdict("$header.$tampered.$signature", $this->trust))->toBe('signature')
        // Claims are not parsed before the signature holds.
        ->and(selVerdict("$header.".StrictBase64Url::encode('{').".$signature", $this->trust))->toBe('signature')
        ->and(selVerdict("$header.$payload.$zero", $this->trust))->toBe('signature')
        ->and(selVerdict("$header.$payload.$short", $this->trust))->toBe('signature encoding')
        ->and(selVerdict($jws, fn () => $other->publicKey))->toBe('signature')
        ->and(selVerdict($jws, fn () => null))->toBe('unknown kid')
        ->and(selVerdict($jws, fn () => Synthetic::key('another')->publicKey))->toBe('unknown kid')
        ->and(selVerdict(selForge(SEL_HEADER, $duplicateClaim, $this->key), $this->trust))->toBe('payload json')
        ->and(selVerdict(selForge($duplicateHeader, $bytes, $this->key), $this->trust))->toBe('header decode')
        ->and(selVerdict("$jws\n", $this->trust))->toBe('compact form')
        ->and(selVerdict("$jws.", $this->trust))->toBe('compact form')
        ->and(selVerdict(str_repeat('a', 8193), $this->trust))->toBe('compact form');
});

it('issues nothing outside the lifetime and origin rules', function (array $changes): void {
    try {
        $this->signer->sign(selClaims($changes), $this->key);
    } catch (JwsIssuanceFailed $failed) {
        expect($failed->reason->value)->toBe('claim semantics');

        return;
    }
    throw new LogicException('issued');
})->with([
    'one second too long' => [['exp' => 1795780981]],
    'no lifetime' => [['iat' => 1795780920, 'nbf' => 1795780910]],
    'never active' => [['nbf' => 1795780920]],
    'another origin' => [['origin' => 'https://console.example.invalid']],
]);

it('accepts the longest lifetime and is strict on exp, with skew on nbf only', function (): void {
    $jws = $this->signer->sign(selClaims(['exp' => 1795780980]), $this->key);
    $verified = (new SelectionJwsVerifier(Schemas::validator()))->verify($jws, $this->trust);

    expect($verified->activeAt(1795780769))->toBeFalse()
        ->and($verified->activeAt(1795780770))->toBeTrue()
        ->and($verified->activeAt(1795780979))->toBeTrue()
        ->and($verified->activeAt(1795780980))->toBeFalse()
        ->and($verified->activeAt(1795780981))->toBeFalse();
});
