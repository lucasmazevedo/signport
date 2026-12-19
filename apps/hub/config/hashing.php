<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Account passwords: Argon2id, which (unlike bcrypt) has no 72-byte input limit. `verify` makes the framework
// refuse a stored hash of another algorithm instead of checking it.
return [
    'driver' => 'argon2id',
    'bcrypt' => ['rounds' => 12, 'verify' => true, 'limit' => null],
    'argon' => ['memory' => 65536, 'threads' => 1, 'time' => 4, 'verify' => true],
    'rehash_on_login' => true,
];
