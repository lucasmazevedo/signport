<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use RuntimeException;

/** The request is well formed and cannot be accepted (422). The reason is for tests; the answer is the canonical error. */
final class RequestInvalid extends RuntimeException {}
