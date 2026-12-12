<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\LocalAuthorization\IssuanceRefused;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;

// One issuance in its own process and database session, optionally stopped or killed at a named checkpoint.
// usage: issue-child.php <user> <attempt> <idempotency-key|-> [<pause|kill> <point>]
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
[, $user, $attempt, $key] = $argv;
$mode = $argv[4] ?? null;
$point = $argv[5] ?? null;
if ($mode !== null && $point !== null) {
    $app->instance(Checkpoints::class, new class($mode, $point) implements Checkpoints
    {
        public function __construct(private string $mode, private string $point) {}

        public function reached(string $point): void
        {
            if ($point !== $this->point) {
                return;
            }
            if ($this->mode === 'kill') {
                posix_kill((int) getmypid(), 9);
            }
            fwrite(STDOUT, "reached\n");
            fgets(STDIN);
        }
    });
}
try {
    $body = $app->make(IssueAuthorization::class)->issue($user, $attempt, $key === '-' ? null : $key);
    fwrite(STDOUT, 'issued '.base64_encode($body)."\n");
} catch (IssuanceRefused $refused) {
    fwrite(STDOUT, "refused {$refused->refusal->value}\n");
}
