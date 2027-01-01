<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

enum Mode: string
{
    case Production = 'production';
    case Development = 'development';
    case Testing = 'testing';
    case Prealpha = 'prealpha';
    case Staging = 'staging';
}
