<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Files;

use RuntimeException;

/** A private file or directory that is missing, unreadable or not safe to use. Never carries file content. */
final class FileProblem extends RuntimeException {}
