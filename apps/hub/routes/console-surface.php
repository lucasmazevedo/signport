<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\Account\AuthController;
use App\Http\Controllers\Web\Account\ConsoleController;
use Illuminate\Support\Facades\Route;

// The Console surface (ADR-0020): developer access. The prefix is '' on its own host and '/console' on the App's.
Route::middleware(['signport.surface:console', 'signport.session', 'signport.web', 'signport.csrf'])->group(function (): void {
    Route::get('/entrar', [AuthController::class, 'showLogin']);
    Route::post('/entrar', [AuthController::class, 'login']);
    Route::middleware('signport.web-user')->group(function (): void {
        Route::get('/', ConsoleController::class);
        Route::post('/sair', [AuthController::class, 'logout']);
    });
});
