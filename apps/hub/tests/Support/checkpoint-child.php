<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Files\Checkpoints;
use Illuminate\Foundation\Application;
use Symfony\Component\Console\Input\ArgvInput;

// Runs an artisan command up to a named checkpoint: kill|pause POINT COMMAND...
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
[, $mode, $point] = $argv;
$app->booted(function () use ($app, $mode, $point): void {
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
});
exit($app->handleCommand(new ArgvInput(['artisan', ...array_slice($argv, 3)])));
