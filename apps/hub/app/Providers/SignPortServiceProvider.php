<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Providers;

use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\StageGate;
use App\Infrastructure\Contracts\SchemaValidator;
use Illuminate\Foundation\Application;
use Illuminate\Support\ServiceProvider;

final class SignPortServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // One canonical schema set, from the repository; the path is not configurable, so it cannot be redirected.
        $this->app->singleton(SchemaValidator::class, fn (): SchemaValidator => new SchemaValidator(
            $this->app->basePath('../../packages/protocol/schemas'),
        ));

        $this->app->bind(StageGate::class, fn (): StageGate => StageGate::ofThisBuild());

        $this->app->bind(OperatingMode::class, function (): OperatingMode {
            $configured = config('signport.operating_mode');

            $environment = config('app.env');

            return new OperatingMode(
                is_string($configured) ? $configured : null,
                (string) $this->app->environment(),
                is_string($environment) ? $environment : 'production',
                $this->app instanceof Application && $this->app->configurationIsCached(),
                $this->app->make(StageGate::class),
            );
        });
    }
}
