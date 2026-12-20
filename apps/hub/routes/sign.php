<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\Web\SignPlaceholderController;
use Illuminate\Support\Facades\Route;

// The signing link of MVP-3, before hosted signing (MVP-4), on the issuer origin: no session, no lookup, no script.
// Only GET: nothing here changes state.
Route::get('/sign/{signingRequest}', SignPlaceholderController::class)
    ->middleware('signport.surface:app')
    ->where('signingRequest', '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}');
