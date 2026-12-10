<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Sealing\ResponseSealer;
use App\Infrastructure\Cryptography\Sealing\SealingContext;
use App\Infrastructure\Cryptography\Sealing\SealingFailure;
use App\Infrastructure\Cryptography\Sealing\SealingKey;
use Tests\Support\Synthetic;

/** @param array<string, mixed> $changes */
function sealingContext(array $changes = []): SealingContext
{
    return new SealingContext(...$changes + [
        'installationId' => Synthetic::uuid(1), 'restoreEpoch' => 3, 'authorizationId' => Synthetic::uuid(2),
        'jti' => Synthetic::uuid(3), 'tenantId' => Synthetic::uuid(4), 'membershipId' => Synthetic::uuid(5),
        'idempotencyRecordId' => Synthetic::uuid(6),
    ]);
}

beforeEach(function (): void {
    $this->key = new SealingKey(Synthetic::uuid(7), random_bytes(32));
    $this->sealer = new ResponseSealer;
    $this->find = fn (string $id): ?SealingKey => $id === $this->key->id ? $this->key : null;
});

it('builds the version 1 envelope over the fixed-width AAD', function (): void {
    $body = '{"authorization_id":"synthetic"}';
    $envelope = $this->sealer->seal($body, sealingContext(), $this->key);
    $raw = fn (int $n): string => (string) hex2bin(str_replace('-', '', Synthetic::uuid($n)));
    $aad = "signport.sealed-issue-response.v1\0".$raw(1)."\0\0\0\x03".$raw(2).$raw(3).$raw(4).$raw(5).$raw(6).$raw(7);

    expect($envelope[0])->toBe("\x01")
        ->and(substr($envelope, 1, 16))->toBe($raw(7))
        ->and(strlen($envelope))->toBe(1 + 16 + 24 + strlen($body) + 16)
        ->and(sealingContext()->aad($this->key->id))->toBe($aad)
        ->and(sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($envelope, 41), $aad, substr($envelope, 17, 24), $this->key->bytes()))->toBe($body)
        ->and($this->sealer->open($envelope, sealingContext(), $this->find))->toBe($body)
        ->and($this->sealer->open($this->sealer->seal('', sealingContext(), $this->key), sealingContext(), $this->find))->toBe('');
});

it('uses a fresh nonce every time', function (): void {
    $nonces = array_map(fn () => substr($this->sealer->seal('x', sealingContext(), $this->key), 17, 24), range(1, 200));
    expect(array_unique($nonces))->toHaveCount(200);
});

it('opens only under the exact context', function (string $field, mixed $other): void {
    $envelope = $this->sealer->seal('body', sealingContext(), $this->key);
    expect(fn () => $this->sealer->open($envelope, sealingContext([$field => $other]), $this->find))->toThrow(SealingFailure::class);
})->with([
    ['installationId', Synthetic::uuid(99)], ['restoreEpoch', 4], ['authorizationId', Synthetic::uuid(99)],
    ['jti', Synthetic::uuid(99)], ['tenantId', Synthetic::uuid(99)], ['membershipId', Synthetic::uuid(99)],
    ['idempotencyRecordId', Synthetic::uuid(99)],
]);

it('refuses any altered, truncated or extended envelope', function (): void {
    $envelope = $this->sealer->seal('body', sealingContext(), $this->key);
    // A resolver that returns the right key for any identifier it is asked about must still not help an attacker.
    $anyId = fn (string $id): SealingKey => new SealingKey($id, $this->key->bytes());
    for ($i = 0; $i < strlen($envelope); $i++) {
        $altered = $envelope;
        $altered[$i] = chr(ord($altered[$i]) ^ 1);
        foreach ([$this->find, $anyId] as $find) {
            try {
                $this->sealer->open($altered, sealingContext(), $find);
                throw new LogicException('opened an altered envelope at byte '.$i);
            } catch (SealingFailure|InvalidArgumentException $e) {
                expect($e)->toBeInstanceOf(SealingFailure::class);
            }
        }
    }
    foreach (['', "\x01", substr($envelope, 0, 56), substr($envelope, 0, -1), $envelope.'x'] as $broken) {
        expect(fn () => $this->sealer->open($broken, sealingContext(), $this->find))->toThrow(SealingFailure::class);
    }
});

it('refuses an unknown or mismatched key', function (): void {
    $envelope = $this->sealer->seal('body', sealingContext(), $this->key);
    expect(fn () => $this->sealer->open($envelope, sealingContext(), fn () => null))->toThrow(SealingFailure::class)
        ->and(fn () => $this->sealer->open($envelope, sealingContext(), fn () => new SealingKey(Synthetic::uuid(8), $this->key->bytes())))->toThrow(SealingFailure::class)
        ->and(fn () => $this->sealer->open($envelope, sealingContext(), fn (string $id) => new SealingKey($id, random_bytes(32))))->toThrow(SealingFailure::class);
});

it('refuses malformed keys and context values', function (): void {
    expect(fn () => new SealingKey(Synthetic::uuid(7), random_bytes(31)))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new SealingKey('not-a-uuid', random_bytes(32)))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new SealingKey(strtoupper(Synthetic::uuid(171)), random_bytes(32)))->toThrow(InvalidArgumentException::class)
        ->and(fn () => sealingContext(['restoreEpoch' => -1]))->toThrow(InvalidArgumentException::class)
        ->and(fn () => sealingContext(['restoreEpoch' => 0x100000000]))->toThrow(InvalidArgumentException::class)
        ->and(fn () => sealingContext(['jti' => 'x']))->toThrow(InvalidArgumentException::class)
        ->and(fn () => sealingContext(['tenantId' => Synthetic::uuid(4)."\n"]))->toThrow(InvalidArgumentException::class)
        ->and(fn () => sealingContext(['tenantId' => 'x'.Synthetic::uuid(4)]))->toThrow(InvalidArgumentException::class);
});

it('keeps key bytes out of dumps and serialization', function (): void {
    expect(print_r($this->key, true))->toContain('[redacted]')
        ->and(fn () => serialize($this->key))->toThrow(LogicException::class)
        ->and(fn () => serialize(Synthetic::key()))->toThrow(LogicException::class)
        ->and(print_r(Synthetic::key(), true))->not->toContain('PRIVATE KEY');
});

it('fails the same way when the stored key identifier is not a UUID', function (int $byte): void {
    $envelope = $this->sealer->seal('body', sealingContext(), $this->key);
    $envelope[$byte] = "\x00";
    $asked = [];
    $find = function (string $id) use (&$asked): SealingKey {
        $asked[] = $id;

        return new SealingKey($id, $this->key->bytes());
    };
    expect(fn () => $this->sealer->open($envelope, sealingContext(), $find))->toThrow(SealingFailure::class)
        ->and($asked)->toBe([]);
})->with(['version nibble' => [7], 'variant bits' => [9]]);
