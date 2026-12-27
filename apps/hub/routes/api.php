<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Api\V1\ConsumeAuthorizationController;
use App\Http\Controllers\Api\V1\InstanceController;
use App\Http\Controllers\Api\V1\IssueAuthorizationController;
use App\Http\Controllers\Api\V1\RevokeAuthorizationController;
use App\Http\Controllers\Api\V1\StartAttemptController;
use App\Http\Controllers\Api\V1\SubmitSignatureController;
use App\Http\Controllers\Web\AttemptStatusController;
use App\Http\Controllers\Web\ConsentController;
use App\Http\Controllers\Web\SessionController;
use App\Http\Controllers\WellKnown\JwksController;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

// The public identity routes (A2a), issuance (A5), consumption and revocation (A6a). Authorization routes carry the
// 'signport.gate:<action>' middleware. Unknown routes answer 404 NOT_FOUND.
Route::middleware(['signport.host', 'signport.gate:issue', 'signport.session', 'signport.user', 'signport.csrf'])->group(function (): void {
    Route::post('/api/v1/local/authorizations', IssueAuthorizationController::class);
});
// The native host: no session and no cookies; the single-use token in the body is the only credential.
Route::middleware(['signport.host', 'signport.gate:consume'])->group(function (): void {
    Route::post('/api/v1/local/authorizations/consume', ConsumeAuthorizationController::class);
});
Route::middleware(['signport.host', 'signport.gate:revoke', 'signport.session', 'signport.user', 'signport.csrf'])->group(function (): void {
    Route::post('/api/v1/local/authorizations/{authorization}/revoke', RevokeAuthorizationController::class)->where('authorization', '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}');
});

// The start of an attempt and the raw signature, from the signer's page (ADR-0023). Where the signing selection is
// switched off, both are "not found".
Route::middleware(['signport.host', 'signport.browser-selection', 'signport.session', 'signport.user', 'signport.csrf'])->group(function (): void {
    Route::post('/api/v1/local/signing-requests/{signingRequest}/attempts', StartAttemptController::class)->whereUuid('signingRequest')
        ->middleware('signport.gate:start_attempt');
    Route::post('/api/v1/local/attempts/{attempt}/signature', SubmitSignatureController::class)->whereUuid('attempt');
});

// The signer's pages: login, the consent view over the exact document (plan §18.1, AC-39) and the attempt status (§15.4).
Route::middleware(['signport.host', 'signport.session', 'signport.page', 'signport.csrf'])->group(function (): void {
    Route::get('/login', [SessionController::class, 'show']);
    Route::post('/login', [SessionController::class, 'store']);
    Route::post('/logout', [SessionController::class, 'destroy']);
    Route::middleware('signport.user')->whereUuid('attempt')->group(function (): void {
        Route::get('/consent/{attempt}', [ConsentController::class, 'show']);
        Route::get('/consent/{attempt}/document', [ConsentController::class, 'document']);
        Route::post('/consent/{attempt}', [ConsentController::class, 'store']);
        Route::post('/consent/{attempt}/withdraw', [ConsentController::class, 'withdraw']);
        Route::get('/attempts/{attempt}', [AttemptStatusController::class, 'show']);
    });
});
Route::middleware(['signport.host', 'throttle:signport.public'])->group(function (): void {
    Route::get('/.well-known/jwks.json', JwksController::class);
    Route::get('/api/v1/instance', InstanceController::class);
});

// The framework would answer 200 to OPTIONS on any of its routes; the contract says 404 (C-01).
Route::options('/{path}', fn () => throw new NotFoundHttpException)->where('path', '.*');
