<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

// Router of one `php -S` process: the application over real HTTP, for tests only.
// The concurrency tests run without a rate limiter (plan §20). A request may name an advisory lock to wait on before
// it is handled (X-Test-Barrier) and a delay in microseconds after it (X-Test-Delay).
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$kernel = $app->make(Kernel::class);
$request = Request::capture();
$app->instance('request', $request);
$kernel->bootstrap();
config()->set('signport.consumptions_per_minute_per_network', PHP_INT_MAX);

$barrier = $request->headers->get('X-Test-Barrier');
if ($barrier !== null) {
    DB::select('SELECT pg_advisory_lock_shared(?)', [(int) $barrier]);
    DB::select('SELECT pg_advisory_unlock_shared(?)', [(int) $barrier]);
    usleep((int) $request->headers->get('X-Test-Delay'));
}
$response = $kernel->handle($request);
$response->send();
$kernel->terminate($request, $response);
