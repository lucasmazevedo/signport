<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\Account\AuthController;
use App\Http\Controllers\Web\Account\ConsoleController;
use App\Http\Controllers\Web\Console\ApplicationsController;
use App\Http\Controllers\Web\Console\CredentialsController;
use App\Http\Controllers\Web\Console\DeveloperAccessController;
use App\Http\Controllers\Web\Console\SigningRequestsController;
use Illuminate\Support\Facades\Route;

// The Console surface (ADR-0020): developer access. The prefix is '' on its own host and '/console' on the App's.
Route::middleware(['signport.surface:console', 'signport.session', 'signport.web', 'signport.csrf'])->group(function (): void {
    Route::get('/entrar', [AuthController::class, 'showLogin']);
    Route::post('/entrar', [AuthController::class, 'login']);
    Route::middleware('signport.web-user')->group(function (): void {
        Route::get('/', ConsoleController::class);
        Route::post('/sair', [AuthController::class, 'logout']);
        Route::post('/developer-access', DeveloperAccessController::class)->middleware('signport.console-limit:activate');
        // Emergency: also for the owner of a suspended workspace, and for nothing else.
        Route::post('/applications/{application}/credentials/{credential}/revoke', [CredentialsController::class, 'revoke'])
            ->whereUuid(['application', 'credential'])->middleware(['signport.developer:revocation', 'signport.console-limit:revoke']);
        // Restricted: the workspace's developer access must be on. The identifiers are UUIDs or the route does not exist.
        Route::middleware('signport.developer')->group(function (): void {
            Route::get('/applications', [ApplicationsController::class, 'index']);
            Route::get('/applications/new', [ApplicationsController::class, 'create']);
            Route::post('/applications', [ApplicationsController::class, 'store'])->middleware('signport.console-limit:application');
            Route::get('/requests', [SigningRequestsController::class, 'index']);
            Route::whereUuid('signingRequest')->group(function (): void {
                Route::get('/requests/{signingRequest}', [SigningRequestsController::class, 'show']);
                Route::post('/requests/{signingRequest}/cancel', [SigningRequestsController::class, 'cancel'])->middleware('signport.console-limit:edit');
            });
            Route::whereUuid(['application', 'credential'])->group(function (): void {
                Route::get('/applications/{application}', [ApplicationsController::class, 'show']);
                Route::put('/applications/{application}', [ApplicationsController::class, 'update'])->middleware('signport.console-limit:edit');
                Route::post('/applications/{application}/disable', [ApplicationsController::class, 'disable'])->middleware('signport.console-limit:revoke');
                Route::post('/applications/{application}/credentials', [CredentialsController::class, 'store'])->middleware('signport.console-limit:credential');
                Route::post('/applications/{application}/credentials/{credential}/rotate', [CredentialsController::class, 'rotate'])->middleware('signport.console-limit:credential');
            });
        });
    });
});
