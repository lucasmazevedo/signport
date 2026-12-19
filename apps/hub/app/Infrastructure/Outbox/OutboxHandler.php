<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Outbox;

/** Delivers one kind of outbox event. It throws when the delivery did not happen; it must be safe to repeat. */
interface OutboxHandler
{
    /** @return list<string> the event kinds this handler delivers */
    public function kinds(): array;

    /** @param array<array-key, mixed> $payload */
    public function handle(string $kind, array $payload): void;
}
