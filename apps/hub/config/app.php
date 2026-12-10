<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// APP_ENV defaults to production so that an unconfigured installation is closed.
return [
    'name' => 'SignPort Hub',
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
    'key' => env('APP_KEY'),
    'cipher' => 'aes-256-gcm',
    'timezone' => 'UTC',
];
