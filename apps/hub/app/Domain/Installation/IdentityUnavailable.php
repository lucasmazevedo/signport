<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use RuntimeException;

/** The installation has no identity that can be trusted now: not initialized, misconfigured or contradictory. */
final class IdentityUnavailable extends RuntimeException {}
