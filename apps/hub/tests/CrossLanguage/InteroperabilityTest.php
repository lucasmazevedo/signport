<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use App\Infrastructure\Cryptography\Jws\JwsSigner;
use App\Infrastructure\Cryptography\Jws\JwsVerifier;
use Tests\Support\Corpus;
use Tests\Support\Node;
use Tests\Support\Schemas;
use Tests\Support\Synthetic;

// The bounded sizes run in routine CI; larger recorded runs raise SIGNPORT_DIFF_SCALE (plan §20, A0S-REV-02).
function scale(int $routine): int
{
    return $routine * max(1, (int) getenv('SIGNPORT_DIFF_SCALE'));
}

it('issues tokens that the Protocol reference verifier accepts', function (): void {
    $key = Synthetic::key();
    $claims = Synthetic::claims();
    $jws = (new JwsSigner(new JwsVerifier(Schemas::validator())))->sign($claims, $key);

    $vectors = json_decode((string) file_get_contents(Schemas::protocolPath('fixtures/v1/crypto/authorization-jws.vectors.json')), true, 512, JSON_THROW_ON_ERROR);
    $details = openssl_pkey_get_details(openssl_pkey_get_public($key->publicKey->pem));
    $trust = $vectors['trust'];
    $trust['jwks']['keys'] = [[
        'kty' => 'EC', 'crv' => 'P-256', 'use' => 'sig', 'alg' => 'ES256', 'kid' => $key->kid,
        'x' => StrictBase64Url::encode(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)),
        'y' => StrictBase64Url::encode(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT)),
    ]];
    $ctx = ['trust' => $trust, 'now' => $claims->get('nbf'), 'senderOrigin' => $vectors['sender_origin'], 'command' => $vectors['command']];
    $tampered = substr($jws, 0, -6).($jws[-6] === 'A' ? 'B' : 'A').substr($jws, -5);

    expect(Node::ask('verify', [['jws' => $jws, 'ctx' => $ctx], ['jws' => $tampered, 'ctx' => $ctx]]))
        ->toBe(['valid', 'AUTHORIZATION_INVALID: signature']);
});

it('canonicalizes a seeded corpus exactly like canonicalize 5.1.0', function (): void {
    $corpus = new Corpus(20261210);
    $texts = [];
    for ($i = 0; $i < scale(3000); $i++) {
        $texts[] = $corpus->document();
    }
    for ($i = 0; $i < scale(10000); $i++) {
        $texts[] = $corpus->number();
    }

    foreach (array_chunk($texts, 20000) as $chunk) {
        $expected = Node::ask('jcs', array_map(fn (string $text): array => ['text' => $text], $chunk));
        $differences = [];
        foreach ($chunk as $i => $text) {
            if (Jcs::canonicalizeText($text) !== $expected[$i]) {
                $differences[] = $text;
            }
        }
        expect($differences)->toBe([]);
    }
});

it('accepts and refuses the same bytes as the reference strict parser', function (bool $integerProfile): void {
    $corpus = new Corpus($integerProfile ? 7 : 8);
    $profile = $integerProfile ? JsonProfile::authorization() : JsonProfile::generic(6144);
    $inputs = [];
    for ($i = 0; $i < scale(1500); $i++) {
        $valid = $corpus->document();
        array_push($inputs, $valid, $corpus->mutated($valid), $corpus->mutated($valid));
    }
    foreach ([63, 64, 65] as $depth) {
        $inputs[] = str_repeat('[', $depth).str_repeat(']', $depth);
        $inputs[] = str_repeat('{"a":', $depth).'1'.str_repeat('}', $depth);
    }
    foreach ([6143, 6144, 6145] as $bytes) {
        $inputs[] = '"'.str_repeat('a', $bytes - 2).'"';
    }

    $expected = Node::ask('json', array_map(fn (string $input): array => [
        'b64' => base64_encode($input), 'integerProfile' => $integerProfile, 'maxBytes' => 6144, 'maxDepth' => 64,
    ], $inputs));

    $differences = [];
    foreach ($inputs as $i => $input) {
        try {
            StrictJson::decode($input, $profile);
            $accepted = true;
        } catch (StrictJsonException) {
            $accepted = false;
        }
        if ($accepted !== $expected[$i]) {
            $differences[] = base64_encode($input);
        }
    }
    expect($differences)->toBe([])
        // The corpus must exercise both outcomes, or parity would be vacuous.
        ->and(count(array_filter($expected)))->toBeGreaterThan(1000)
        ->and(count(array_filter($expected, fn (bool $a): bool => ! $a)))->toBeGreaterThan(1000);
})->with(['authorization profile' => [true], 'generic profile' => [false]]);

it('decodes Base64url like the reference verifier', function (): void {
    $corpus = new Corpus(9);
    $texts = ['AA', 'AB', 'AAA=', 'A', '+/', 'a b', "AA\n"];
    for ($i = 0; $i < scale(2000); $i++) {
        $encoded = StrictBase64Url::encode($corpus->bytes(40));
        array_push($texts, $encoded, $encoded.'A', substr($encoded, 0, -1), $encoded.'=');
    }
    // The reference works on non-empty segments; the empty string is covered by the unit test.
    $texts = array_values(array_filter($texts, fn (string $text): bool => $text !== ''));
    $expected = Node::ask('base64url', array_map(fn (string $text): array => ['text' => $text], $texts));

    $differences = [];
    foreach ($texts as $i => $text) {
        try {
            $actual = base64_encode(StrictBase64Url::decode($text));
        } catch (InvalidArgumentException) {
            $actual = null;
        }
        if ($actual !== $expected[$i]) {
            $differences[] = $text;
        }
    }
    expect($differences)->toBe([]);
});
