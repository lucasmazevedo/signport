<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Accounts\Workspaces;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Database\Connection;
use Illuminate\Foundation\Application;

// One account action in its own process and database session, so that two of them really compete.
// usage: accounts-child.php verify <token> | reset <token> <password> | provision <user id>
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
config()->set('signport.operating_mode', 'testing');
[, $action, $first] = $argv;
$answer = match ($action) {
    'verify' => $app->make(AccountService::class)->verifyEmail($first, $argv[3]) === AccountService::VERIFIED ? 'true' : 'false',
    'reset' => $app->make(AccountService::class)->resetPassword($first, $argv[3]) ? 'true' : 'false',
    'provision' => $app->make(Connection::class)->transaction(function () use ($app, $first): string {
        $app->make(Workspaces::class)->provisionPersonal($first);

        return 'done';
    }),
    default => throw new LogicException($action),
};
fwrite(STDOUT, "ok $answer\n");
