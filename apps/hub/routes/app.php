<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\Account\AuthController;
use App\Http\Controllers\Web\Account\HomeController;
use App\Http\Controllers\Web\Account\SettingsController;
use Illuminate\Support\Facades\Route;

// The App surface (ADR-0020): accounts and, later, documents. Served only on the issuer origin.
Route::middleware(['signport.surface:app', 'signport.session', 'signport.web', 'signport.csrf'])->group(function (): void {
    Route::get('/entrar', [AuthController::class, 'showLogin']);
    Route::post('/entrar', [AuthController::class, 'login']);
    Route::get('/cadastro', [AuthController::class, 'showRegister']);
    Route::post('/cadastro', [AuthController::class, 'register']);
    Route::get('/verificar-email', [AuthController::class, 'showVerify']);
    Route::post('/verificar-email', [AuthController::class, 'verify']);
    Route::get('/reenviar-confirmacao', [AuthController::class, 'showResend']);
    Route::post('/reenviar-confirmacao', [AuthController::class, 'resend']);
    Route::get('/recuperar-senha', [AuthController::class, 'showForgot']);
    Route::post('/recuperar-senha', [AuthController::class, 'forgot']);
    Route::get('/redefinir-senha', [AuthController::class, 'showReset']);
    Route::post('/redefinir-senha', [AuthController::class, 'reset']);
    Route::middleware('signport.web-user')->group(function (): void {
        Route::get('/', HomeController::class);
        Route::get('/configuracoes', [SettingsController::class, 'show']);
        Route::put('/configuracoes/perfil', [SettingsController::class, 'profile']);
        Route::put('/configuracoes/senha', [SettingsController::class, 'password']);
        Route::post('/sair', [AuthController::class, 'logout']);
        Route::post('/sair/todos', [AuthController::class, 'logoutEverywhere']);
    });
});
