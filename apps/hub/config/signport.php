<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

return [
    // production | development | testing | prealpha. No default: missing or unknown is closed.
    'operating_mode' => env('SIGNPORT_OPERATING_MODE'),
    'max_body_bytes' => 65536,
];
