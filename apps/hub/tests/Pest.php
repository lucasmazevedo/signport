<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Middleware\RequireRecordedDeployment;
use Tests\TestCase;

pest()->extend(TestCase::class)->in('Feature', 'Contract', 'Integration');
// Feature tests exercise the HTTP contract with their own routes and no prepared database: the deployment check, which
// reads it, is covered by the integration tests.
pest()->beforeEach(function (): void {
    $this->withoutMiddleware(RequireRecordedDeployment::class);
})->in('Feature');
