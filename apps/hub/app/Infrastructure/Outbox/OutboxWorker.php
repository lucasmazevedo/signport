<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Outbox;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use Illuminate\Database\Connection;
use Throwable;

/** One pass over the due events. A failure of one never stops the others, and nothing is logged but a class and a code. */
final readonly class OutboxWorker
{
    /** @param iterable<OutboxHandler> $handlers */
    public function __construct(
        private Outbox $outbox,
        private Connection $database,
        private AuditRecorder $audit,
        private iterable $handlers,
        private int $maxAttempts,
        private int $leaseSeconds = 60,
    ) {}

    /** @return array{sent: int, retried: int, failed: int} */
    public function runOnce(int $limit = 20): array
    {
        $counts = ['sent' => 0, 'retried' => 0, 'failed' => 0];
        // One claim at a time: a lease then has to cover one delivery, not a whole batch.
        for ($done = 0; $done < $limit && ($event = $this->outbox->claim(1, $this->leaseSeconds)[0] ?? null) !== null; $done++) {
            try {
                $this->handlerFor($event['kind'])->handle($event['kind'], $event['payload']);
                $this->outbox->markSent($event['id'], $event['attempts']);
                $counts['sent']++;
            } catch (Throwable $e) {
                $code = 'E_'.strtoupper(substr(preg_replace('/[^A-Za-z0-9]/', '_', (new \ReflectionClass($e))->getShortName()) ?? 'ERROR', 0, 40));
                $final = $this->outbox->markFailure($event['id'], $code, $event['attempts'], $this->maxAttempts);
                if ($final) {
                    $this->database->transaction(fn () => $this->audit->record(AuditEvent::OutboxEventFailed, ActorType::System, $event['id'], ['reason' => 'attempts_exhausted']));
                    $counts['failed']++;
                } else {
                    $counts['retried']++;
                }
            }
        }

        return $counts;
    }

    private function handlerFor(string $kind): OutboxHandler
    {
        foreach ($this->handlers as $handler) {
            if (in_array($kind, $handler->kinds(), true)) {
                return $handler;
            }
        }
        throw new \UnexpectedValueException('no handler for this kind');
    }
}
