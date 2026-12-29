<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\Signatures\ResultController;
use App\Http\Controllers\Web\Signatures\SelectionController;
use App\Http\Controllers\Web\Signatures\SentRequestsController;
use App\Http\Controllers\Web\Signatures\SignaturesController;
use Illuminate\Support\Facades\Route;

// The signatures of the signed-in person (MVP-4a). Same guarded group as the documents.
Route::middleware(['signport.surface:app', 'signport.session', 'signport.web', 'signport.csrf', 'signport.web-user'])->group(function (): void {
    Route::get('/assinaturas', [SignaturesController::class, 'index']);
    Route::whereUuid(['signing', 'document'])->group(function (): void {
        Route::get('/assinaturas/{signing}', [SignaturesController::class, 'show']);
        Route::get('/assinaturas/{signing}/documento', [SignaturesController::class, 'preview']);
        Route::get('/assinaturas/{signing}/arquivo', [SignaturesController::class, 'download']);
        Route::get('/assinaturas/{signing}/resultado', [ResultController::class, 'show']);
        Route::get('/assinaturas/{signing}/resultado/estado', [ResultController::class, 'state']);
        Route::get('/assinaturas/{signing}/assinado', [ResultController::class, 'file']);
        Route::post('/assinaturas/{signing}/cancelar', [SignaturesController::class, 'cancel']);
        // The signing selection (ADR-0022): development, testing and staging, and only when switched on.
        Route::get('/assinaturas/{signing}/selecao', [SelectionController::class, 'state'])->middleware('signport.browser-selection');
        Route::post('/assinaturas/{signing}/selecao', [SelectionController::class, 'authorize'])->middleware(['signport.browser-selection', 'signport.gate:selection']);
        // Only reduces trust, so no operating gate.
        Route::post('/assinaturas/{signing}/selecao/retirada', [SelectionController::class, 'withdraw'])->middleware('signport.browser-selection');
        Route::post('/assinaturas/{signing}/selecao/certificado', [SelectionController::class, 'receive'])->middleware(['signport.browser-selection', 'signport.gate:selection']);
        Route::post('/documentos/{document}/versoes/{number}/assinatura', [SignaturesController::class, 'store'])->whereNumber('number');
        Route::get('/documentos/{document}/versoes/{number}/convite', [SentRequestsController::class, 'create'])->whereNumber('number');
        Route::post('/documentos/{document}/versoes/{number}/convite', [SentRequestsController::class, 'store'])->whereNumber('number');
        Route::get('/assinaturas/enviadas/{signing}', [SentRequestsController::class, 'show']);
        Route::post('/assinaturas/enviadas/{signing}/cancelar', [SentRequestsController::class, 'cancel']);
        Route::post('/assinaturas/enviadas/{signing}/reenviar', [SentRequestsController::class, 'resend']);
    });
});
