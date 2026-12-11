<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Api\V1\InstanceController;
use App\Http\Controllers\WellKnown\JwksController;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

// The public identity routes (A2a). The authorization routes arrive with their implementations (A5, A6a) and must
// carry the 'signport.gate:<action>' middleware. Unknown routes answer 404 NOT_FOUND.
Route::middleware(['signport.host', 'throttle:signport.public'])->group(function (): void {
    Route::get('/.well-known/jwks.json', JwksController::class);
    Route::get('/api/v1/instance', InstanceController::class);
});

// The framework would answer 200 to OPTIONS on any of its routes; the contract says 404 (C-01).
Route::options('/{path}', fn () => throw new NotFoundHttpException)->where('path', '.*');
