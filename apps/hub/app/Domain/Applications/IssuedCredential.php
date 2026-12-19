<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use JsonSerializable;
use LogicException;
use SensitiveParameter;

/**
 * A freshly made credential: the public record and the one token that contains the secret. The token exists only in
 * this object; it is never stored, logged or audited, and nothing can produce it again. The object refuses to be
 * serialized or dumped with the token in it.
 */
final readonly class IssuedCredential implements JsonSerializable
{
    /** @param array<string, mixed> $credential */
    public function __construct(public array $credential, #[SensitiveParameter] private string $token) {}

    /** The only way out of the object: the single place that hands the secret to the person who asked for it. */
    public function reveal(): string
    {
        return $this->token;
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['credential' => $this->credential, 'token' => '[hidden]'];
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return ['credential' => $this->credential];
    }

    /** @return never */
    public function __serialize(): array
    {
        throw new LogicException('an issued credential is never serialized');
    }
}
