<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Console\Commands\CheckAuthorizationGate;
use App\Http\CanonicalErrorRenderer;
use App\Http\Middleware\CorrelationId;
use App\Http\Middleware\LimitRequestBody;
use App\Http\Middleware\RequireAuthorizationAction;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Providers\SignPortServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Middleware\ValidatePostSize;
use Illuminate\Http\Request;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(api: __DIR__.'/../routes/api.php', apiPrefix: '')
    ->withProviders([SignPortServiceProvider::class], withBootstrapProviders: false)
    ->withCommands([CheckAuthorizationGate::class])
    ->withMiddleware(function (Middleware $middleware): void {
        // Explicit global stack. No input trimming or null conversion (signed bytes must not be altered),
        // no CORS (no cross-origin consumer exists), no session group yet.
        $middleware->use([
            CorrelationId::class,
            ValidatePostSize::class,
            LimitRequestBody::class,
        ]);
        $middleware->alias(['signport.gate' => RequireAuthorizationAction::class]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // A refused token is an expected client outcome, not an application error, and its trace would carry
        // request data. Auditing refusals belongs to the consume path (A6a).
        $exceptions->dontReport(JwsRejected::class);
        // The Hub is JSON only: every error, whatever APP_DEBUG says, is a canonical HttpError.
        $exceptions->render(fn (Throwable $e, Request $request) => CanonicalErrorRenderer::render($e, $request));
    })
    ->create();
