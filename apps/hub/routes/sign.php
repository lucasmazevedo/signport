<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\Sign\InvitationController;
use App\Http\Controllers\Web\Sign\SignEntryController;
use Illuminate\Support\Facades\Route;

// The signing link (MVP-4a), on the issuer origin. The landing page has no session and reads nothing; only its POST,
// from the same origin and with the CSRF token, carries the token of the link.
$id = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
Route::get('/sign/{signingRequest}', SignEntryController::class)->middleware('signport.surface:app')->where('signingRequest', $id);
Route::middleware(['signport.surface:app', 'signport.session', 'signport.web', 'signport.csrf'])->where(['signingRequest' => $id])->group(function (): void {
    Route::get('/sign/{signingRequest}/sessao', [InvitationController::class, 'session']);
    Route::post('/sign/{signingRequest}/convite', [InvitationController::class, 'exchange']);
    Route::get('/sign/{signingRequest}/revisar', [InvitationController::class, 'review']);
    Route::post('/sign/{signingRequest}/aceitar', [InvitationController::class, 'accept'])->middleware('signport.web-user');
});
