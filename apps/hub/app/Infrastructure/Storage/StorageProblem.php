<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Storage;

use RuntimeException;

/** Messages carry no path, name or content. */
final class StorageProblem extends RuntimeException {}
