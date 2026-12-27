<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\UnconfiguredFinalizationEngine;
use App\Domain\Installation\OperatingMode;
use App\Infrastructure\Engine\EngineFinalizationAdapter;

beforeEach(function (): void {
    config()->set('signport.engine.base_url', 'http://127.0.0.1:9');
    config()->set('signport.engine.service_token', str_repeat('a', 43));
});

function boundEngine(bool $switch, string $mode): string
{
    config()->set('signport.lab_finalization', $switch);
    config()->set('signport.operating_mode', $mode);
    app()->forgetInstance(OperatingMode::class);

    return app(FinalizationEngine::class)::class;
}

it('keeps the Engine port inert unless the laboratory switch is on', function (): void {
    expect(boundEngine(false, 'testing'))->toBe(UnconfiguredFinalizationEngine::class)
        ->and(boundEngine(true, 'testing'))->toBe(EngineFinalizationAdapter::class);
});

it('never binds the real Engine outside development and testing', function (string $mode): void {
    expect(boundEngine(true, $mode))->toBe(UnconfiguredFinalizationEngine::class);
})->with(['production', 'prealpha', '', 'unknown']);
