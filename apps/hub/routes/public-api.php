<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Controllers\PublicApi\CurrentApplicationController;
use Illuminate\Support\Facades\Route;

// The public REST API (ADR-0020, MD-02; contract: packages/protocol/openapi/hub-public.v1.yaml). Served from its own
// host under /api/v1, or from the issuer host in the single-domain profile. Bearer credential only: no session, no
// cookie, no CORS. Every route names its scope with 'signport.scope:<scope>', except the one that only says who
// the caller is. The P1.5 identity routes stay in routes/api.php on the issuer origin.
Route::middleware(['signport.api', 'signport.application'])->group(function (): void {
    Route::get('/api/v1/application', CurrentApplicationController::class);
});
