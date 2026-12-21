<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Outbox;

use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use LogicException;

/**
 * Events written in the transaction of the change that causes them and delivered afterwards, at least once. A
 * worker claims an event with a lease (a dead worker only delays it); a claim is never held across the delivery.
 */
final readonly class Outbox
{
    public function __construct(private Connection $database) {}

    /** @param array<string, string|int> $payload ids and codes only, never a token or a message */
    public function enqueue(string $kind, string $dedupeKey, array $payload): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an outbox event is written in the transaction of its cause');
        }
        $this->database->insert(
            'INSERT INTO outbox_events (kind, dedupe_key, payload) VALUES (?, ?, ?::jsonb) ON CONFLICT (dedupe_key) DO NOTHING',
            [$kind, $dedupeKey, json_encode((object) $payload, JSON_THROW_ON_ERROR)],
        );
    }

    /**
     * An event that is durable with its cause but not yet deliverable: it waits (`available_at` infinity) until the
     * delivery that owns its kind exists (webhooks, a later milestone) and makes it due. Nothing claims it before.
     *
     * @param  array<string, string|int>  $payload  ids and codes only
     */
    public function enqueueHeld(string $kind, string $dedupeKey, array $payload): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an outbox event is written in the transaction of its cause');
        }
        $this->database->insert(
            "INSERT INTO outbox_events (kind, dedupe_key, payload, available_at) VALUES (?, ?, ?::jsonb, 'infinity') ON CONFLICT (dedupe_key) DO NOTHING",
            [$kind, $dedupeKey, json_encode((object) $payload, JSON_THROW_ON_ERROR)],
        );
    }

    /** @return list<array{id: string, kind: string, payload: array<array-key, mixed>, attempts: int}> */
    public function claim(int $limit, int $leaseSeconds): array
    {
        return $this->database->transaction(function () use ($limit, $leaseSeconds): array {
            $rows = $this->database->select(
                "SELECT id FROM outbox_events WHERE status = 'pending' AND available_at <= now() AND (locked_until IS NULL OR locked_until < now())
                 ORDER BY available_at, id LIMIT ? FOR UPDATE SKIP LOCKED",
                [$limit],
            );
            $claimed = [];
            foreach ($rows as $row) {
                $found = $this->database->selectOne(
                    'UPDATE outbox_events SET attempts = attempts + 1, locked_until = now() + make_interval(secs => ?) WHERE id = ? RETURNING id, kind, payload, attempts',
                    [$leaseSeconds, Row::of($row)->string('id')],
                );
                $event = Row::of($found);
                $payload = json_decode($event->string('payload'), true, 8, JSON_THROW_ON_ERROR);
                $claimed[] = ['id' => $event->string('id'), 'kind' => $event->string('kind'), 'payload' => is_array($payload) ? $payload : [], 'attempts' => $event->int('attempts')];
            }

            return $claimed;
        });
    }

    /** `$attempts` identifies the claim: a worker whose lease was taken over changes nothing. */
    public function markSent(string $id, int $attempts): void
    {
        $this->database->update("UPDATE outbox_events SET status = 'sent', sent_at = now(), locked_until = NULL, last_error = NULL WHERE id = ? AND status = 'pending' AND attempts = ?", [$id, $attempts]);
    }

    /** Back to pending after a delay that grows with the attempts, or failed for good. */
    public function markFailure(string $id, string $code, int $attempts, int $maxAttempts): bool
    {
        if ($attempts >= $maxAttempts) {
            // True only when this claim recorded the failure, so the audit never reports one that did not happen.
            return $this->database->update("UPDATE outbox_events SET status = 'failed', locked_until = NULL, last_error = ? WHERE id = ? AND status = 'pending' AND attempts = ?", [$code, $id, $attempts]) === 1;
        }
        $delay = min(3600, 30 * (2 ** ($attempts - 1)));
        $this->database->update(
            "UPDATE outbox_events SET available_at = now() + make_interval(secs => ?), locked_until = NULL, last_error = ? WHERE id = ? AND status = 'pending' AND attempts = ?",
            [$delay, $code, $id, $attempts],
        );

        return false;
    }
}
