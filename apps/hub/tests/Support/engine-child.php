<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\DomainRefused;
use App\Domain\Engine\EngineDispatcher;
use App\Domain\Engine\EngineObservations;
use App\Domain\Engine\StartAttempt;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;

// One Engine action in its own process and database session, optionally stopped or killed at a named checkpoint.
// usage: engine-child.php <create|delete|observe|start> <tenant> <attempt-or-request> [<mode> <point>]
// start also reads CHILD_USER, CHILD_CERT, CHILD_CHAIN (JSON list) and CHILD_ORIGIN from the environment.
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
[, $action, $tenant, $id] = $argv;
$mode = $argv[4] ?? null;
$point = $argv[5] ?? null;
if ($mode !== null && $point !== null) {
    $app->instance(Checkpoints::class, new class($mode, $point) implements Checkpoints
    {
        private bool $done = false;

        public function __construct(private string $mode, private string $point) {}

        public function reached(string $point): void
        {
            if ($this->done || ! fnmatch($this->point, $point)) {
                return;
            }
            $this->done = true;
            if ($this->mode === 'kill') {
                posix_kill((int) getmypid(), 9);
            }
            fwrite(STDOUT, "reached\n");
            fgets(STDIN);
        }
    });
}
try {
    $answer = match ($action) {
        'create' => 'end '.$app->make(EngineDispatcher::class)->create($tenant, $id)->value,
        'delete' => 'end '.$app->make(EngineDispatcher::class)->delete($tenant, $id)->value,
        'observe' => 'observed '.$app->make(EngineObservations::class)->read($tenant, $id, new MonotonicDeadline(15)),
        'start' => 'started '.$app->make(StartAttempt::class)->start(
            new Actor($tenant, (string) getenv('CHILD_USER')), $id, (string) getenv('CHILD_CERT'),
            json_decode((string) getenv('CHILD_CHAIN'), true) ?: [], (string) getenv('CHILD_ORIGIN'),
        ),
        default => throw new LogicException($action),
    };
    fwrite(STDOUT, $answer."\n");
} catch (DomainRefused $refused) {
    fwrite(STDOUT, "refused {$refused->refusal->value}\n");
}
