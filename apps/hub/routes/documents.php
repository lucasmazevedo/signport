<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\Documents\DocumentFileController;
use App\Http\Controllers\Web\Documents\DocumentsController;
use App\Http\Controllers\Web\Documents\DocumentUploadController;
use App\Http\Controllers\Web\Documents\PdfWorkerController;
use Illuminate\Support\Facades\Route;

// The App's documents (MVP-2), served only on the issuer origin and only to a signed-in person. An upload
// (one raw PDF, see App\Http\UploadRoutes) and the bytes of a version share one guard: surface, session, CSRF for every
// state change, then the user. Identifiers in the path are UUIDs and version numbers; anything else is a 404.
Route::middleware(['signport.surface:app', 'signport.session', 'signport.web', 'signport.csrf', 'signport.web-user'])->group(function (): void {
    Route::get('/documentos', [DocumentsController::class, 'index']);
    Route::post('/documentos', [DocumentUploadController::class, 'store']);
    Route::whereUuid('document')->group(function (): void {
        Route::get('/documentos/{document}', [DocumentsController::class, 'show']);
        Route::post('/documentos/{document}/arquivar', [DocumentsController::class, 'archive']);
        Route::post('/documentos/{document}/versoes', [DocumentUploadController::class, 'version']);
        Route::get('/documentos/{document}/versoes/{number}/arquivo', [DocumentFileController::class, 'download'])->whereNumber('number');
        Route::get('/documentos/{document}/versoes/{number}/visualizar', [DocumentFileController::class, 'preview'])->whereNumber('number');
    });
});

// Public code of the viewer (no session, no tenant data): served by the Hub so that it carries its own policy.
Route::middleware('signport.surface:app')->get('/pdfjs-worker/{version}.js', PdfWorkerController::class)->where('version', '\d+\.\d+\.\d+');
