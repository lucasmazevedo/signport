<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\PublicApi\CurrentApplicationController;
use App\Http\Controllers\PublicApi\DocumentsController;
use App\Http\Controllers\PublicApi\SigningRequestsController;
use Illuminate\Support\Facades\Route;

// The public REST API (ADR-0020, MD-02; contract: packages/protocol/openapi/hub-public.v1.yaml). Served from its own
// host under /api/v1, or from the issuer host in the single-domain profile. Bearer credential only: no session, no
// cookie, no CORS. Every route names its scope with 'signport.scope:<scope>', except the one that only says who
// the caller is. The P1.5 identity routes stay in routes/api.php on the issuer origin.
$uuid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
Route::middleware(['signport.api', 'signport.application'])->group(function () use ($uuid): void {
    Route::get('/api/v1/application', CurrentApplicationController::class);
    Route::post('/api/v1/documents', [DocumentsController::class, 'store'])->middleware('signport.scope:documents:write');
    Route::post('/api/v1/signing-requests', [SigningRequestsController::class, 'store'])->middleware('signport.scope:requests:write');
    // The identifiers are lowercase UUIDs or the route does not exist.
    Route::where(['document' => $uuid, 'signingRequest' => $uuid])->group(function (): void {
        Route::get('/api/v1/documents/{document}', [DocumentsController::class, 'show'])->middleware('signport.scope:documents:read');
        Route::post('/api/v1/documents/{document}/versions', [DocumentsController::class, 'version'])->middleware('signport.scope:documents:write');
        Route::get('/api/v1/signing-requests/{signingRequest}', [SigningRequestsController::class, 'show'])->middleware('signport.scope:requests:read');
        Route::post('/api/v1/signing-requests/{signingRequest}/cancel', [SigningRequestsController::class, 'cancel'])->middleware('signport.scope:requests:write');
        Route::get('/api/v1/signing-requests/{signingRequest}/result', [SigningRequestsController::class, 'result'])->middleware('signport.scope:artifacts:read');
        Route::get('/api/v1/signing-requests/{signingRequest}/validation', [SigningRequestsController::class, 'validation'])->middleware('signport.scope:artifacts:read');
        Route::get('/api/v1/signing-requests/{signingRequest}/signed-document', [SigningRequestsController::class, 'signedDocument'])->middleware('signport.scope:artifacts:read');
        Route::post('/api/v1/signing-requests/{signingRequest}/signing-url', [SigningRequestsController::class, 'signingUrl'])->middleware('signport.scope:requests:write');
    });
});
