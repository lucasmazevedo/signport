<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Api\V1\InstanceController;
use App\Http\Controllers\Api\V1\IssueAuthorizationController;
use App\Http\Controllers\Web\ConsentController;
use App\Http\Controllers\Web\SessionController;
use App\Http\Controllers\WellKnown\JwksController;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

// The public identity routes (A2a) and issuance (A5). Authorization routes carry the 'signport.gate:<action>'
// middleware; consume and revoke arrive with A6a. Unknown routes answer 404 NOT_FOUND.
Route::middleware(['signport.host', 'signport.gate:issue', 'signport.session', 'signport.user', 'signport.csrf'])->group(function (): void {
    Route::post('/api/v1/local/authorizations', IssueAuthorizationController::class);
});

// The signer's pages: login and the consent view over the exact document (plan §18.1, AC-39).
Route::middleware(['signport.host', 'signport.session', 'signport.page', 'signport.csrf'])->group(function (): void {
    Route::get('/login', [SessionController::class, 'show']);
    Route::post('/login', [SessionController::class, 'store']);
    Route::post('/logout', [SessionController::class, 'destroy']);
    Route::middleware('signport.user')->whereUuid('attempt')->group(function (): void {
        Route::get('/consent/{attempt}', [ConsentController::class, 'show']);
        Route::get('/consent/{attempt}/document', [ConsentController::class, 'document']);
        Route::post('/consent/{attempt}', [ConsentController::class, 'store']);
        Route::post('/consent/{attempt}/withdraw', [ConsentController::class, 'withdraw']);
    });
});
Route::middleware(['signport.host', 'throttle:signport.public'])->group(function (): void {
    Route::get('/.well-known/jwks.json', JwksController::class);
    Route::get('/api/v1/instance', InstanceController::class);
});

// The framework would answer 200 to OPTIONS on any of its routes; the contract says 404 (C-01).
Route::options('/{path}', fn () => throw new NotFoundHttpException)->where('path', '.*');
