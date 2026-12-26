<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation\Keys;

use App\Domain\Installation\InstallationIdentity;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Keyring\KeyEntry;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use Closure;
use InvalidArgumentException;

/**
 * The keys as a running worker sees them (plan §14.2). A decision runs inside decide(), which holds F0 shared until
 * the decision returns, so the caller must not return before its database outcome is known. Tombstones and the two
 * change counters are read afresh every time; only the private key is cached, and only while neither counter moved.
 */
final class SigningKeyring
{
    private ?Es256PrivateKey $loaded = null;

    /** @var array{int, int}|null file generation and database key_generation at the last load */
    private ?array $loadedAt = null;

    public function __construct(
        private readonly Keyring $keyring,
        private readonly InstallationIdentity $identity,
        private readonly SigningKeyStore $keys,
        private readonly SchemaValidator $schemas,
    ) {}

    /**
     * @template T
     *
     * @param  Closure(self): T  $decision
     * @return T
     */
    public function decide(Closure $decision): mixed
    {
        return $this->keyring->fence->shared(function () use ($decision): mixed {
            // Unreadable change signals refuse every decision, whatever keys it needs.
            $this->keyring->generation();

            return $decision($this);
        });
    }

    /** Unreadable change signals refuse before anything else is looked at. */
    public function requireReadableMetadata(): void
    {
        $this->keyring->generation();
    }

    /** Inside decide(): the one key that may sign. */
    public function signingKey(): Es256PrivateKey
    {
        $installation = $this->identity->current();
        $counters = [$this->keyring->generation(), $installation->keyGeneration];
        $active = array_filter($this->keys->all(), fn (SigningKey $key): bool => $key->status === KeyStatus::Active);
        $row = array_shift($active) ?? throw new KeyringUnavailable('there is no active signing key');
        if (KeyEntry::isKid($row->kid) === false || $this->keyring->isTombstoned($row->kid)) {
            throw new KeyringUnavailable('the active signing key is revoked');
        }
        $entry = $this->keyring->manifest()[$row->kid] ?? null;
        if ($entry?->thumbprint !== $row->thumbprint || $row->environment !== $installation->environment
            || in_array($row->thumbprint, Keyring::SYNTHETIC_THUMBPRINTS, true)) {
            throw new KeyringUnavailable('the active signing key does not match the keyring');
        }
        if ($this->loaded?->kid !== $row->kid || $this->loadedAt !== $counters) {
            $this->loaded = null;
            $key = $this->keyring->privateKey($row->kid);
            if ($key->publicKey->thumbprint() !== $row->thumbprint) {
                throw new KeyringUnavailable('the active private key is not the registered one');
            }
            $this->loaded = $key;
            $this->loadedAt = $counters;
        }

        return $this->loaded;
    }

    /**
     * Inside decide() and a transaction: L3 on the active key, then the key itself. Returns the row id that the
     * authorization records.
     *
     * @return array{string, Es256PrivateKey}
     */
    public function lockSigningKey(): array
    {
        $locked = $this->keys->lockActive() ?? throw new KeyringUnavailable('there is no active signing key');
        $key = $this->signingKey();

        return $key->kid === $locked[1] ? [$locked[0], $key] : throw new KeyringUnavailable('the active signing key changed');
    }

    /** Inside decide() and a transaction: L3 on the key that signed, or null when it is no longer trusted. */
    public function lockVerificationKey(string $keyId): ?Es256PublicKey
    {
        $kid = $this->keys->lock($keyId);

        return $kid === null ? null : $this->verificationKey($kid);
    }

    /**
     * Inside decide() and a transaction: L3 on a key, and whether what was accepted under it may still be used: not
     * revoked, not retired and not tombstoned. A superseded key still may, until it is retired, although past its
     * window it verifies no token any more. A retired key can no longer be revoked, so it vouches for nothing.
     */
    public function lockUsableKey(string $keyId): bool
    {
        $kid = $this->keys->lock($keyId);
        $row = $kid === null ? null : ($this->keys->all()[$kid] ?? null);

        if ($row === null || $this->keyring->isTombstoned((string) $kid)) {
            return false;
        }

        return ! $row->status->isTerminal();
    }

    /** Inside decide(): the key a token names, or null when it is not trusted. Suits JwsVerifier. */
    public function verificationKey(string $kid): ?Es256PublicKey
    {
        $row = $this->keys->all()[$kid] ?? null;
        // A kid from a token reaches the file system only in the keyring's own form.
        if ($row === null || ! KeyEntry::isKid($kid) || $this->keyring->isTombstoned($kid) || ! $row->isTrusted()) {
            return null;
        }

        return $this->publicKey($row);
    }

    /**
     * The JWKS members (plan §14.5). Takes F0 itself.
     *
     * @return list<JsonObject> 1 to 10
     */
    public function published(): array
    {
        return array_map(fn (array $entry): JsonObject => $entry[1]->toJwk(), $this->publishedKeys());
    }

    /**
     * The same keys with their lifecycle state, for the operator's out-of-band verification. Takes F0 itself.
     *
     * @return list<array{KeyStatus, Es256PublicKey}> 1 to 10
     */
    public function publishedKeys(): array
    {
        return $this->decide(fn (): array => $this->keys->bounded(function (): array {
            $this->identity->current();
            $published = [];
            foreach ($this->keys->all() as $row) {
                if ($row->isPublishable() && ! $this->keyring->isTombstoned($row->kid)) {
                    $published[] = [$row->status, $this->publicKey($row)];
                }
            }
            if ($published === [] || count($published) > KeyAdministration::MAX_PUBLISHABLE) {
                throw new KeyringUnavailable('no publishable key set');
            }

            return $published;
        }));
    }

    /** The stored public key, only if it is still the key its thumbprint names. */
    private function publicKey(SigningKey $row): Es256PublicKey
    {
        try {
            $jwk = StrictJson::decode($row->publicJwk, JsonProfile::generic(4096));
            $key = $jwk instanceof JsonObject ? Es256PublicKey::fromJwk($jwk, $this->schemas) : null;
        } catch (StrictJsonException|InvalidArgumentException) {
            $key = null;
        }
        if ($key === null || $key->kid !== $row->kid || $key->thumbprint() !== $row->thumbprint) {
            throw new KeyringUnavailable('a stored public key is not the registered one');
        }

        return $key;
    }
}
