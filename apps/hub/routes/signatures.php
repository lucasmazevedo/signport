<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\Signatures\SignaturesController;
use Illuminate\Support\Facades\Route;

// The signatures of the signed-in person (MVP-4a). Same guarded group as the documents.
Route::middleware(['signport.surface:app', 'signport.session', 'signport.web', 'signport.csrf', 'signport.web-user'])->group(function (): void {
    Route::get('/assinaturas', [SignaturesController::class, 'index']);
    Route::whereUuid(['signing', 'document'])->group(function (): void {
        Route::get('/assinaturas/{signing}', [SignaturesController::class, 'show']);
        Route::get('/assinaturas/{signing}/documento', [SignaturesController::class, 'preview']);
        Route::get('/assinaturas/{signing}/arquivo', [SignaturesController::class, 'download']);
        Route::post('/assinaturas/{signing}/cancelar', [SignaturesController::class, 'cancel']);
        Route::post('/documentos/{document}/versoes/{number}/assinatura', [SignaturesController::class, 'store'])->whereNumber('number');
    });
});
