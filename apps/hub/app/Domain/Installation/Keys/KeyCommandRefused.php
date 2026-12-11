<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation\Keys;

use RuntimeException;

/** A key or installation command that is not allowed in the current state. Nothing was trusted as a result. */
final class KeyCommandRefused extends RuntimeException {}
