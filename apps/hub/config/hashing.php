<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Account passwords: Argon2id, which (unlike bcrypt) has no 72-byte input limit. `verify` stays off so that a hash made
// before this choice is still checked (and replaced at the next change) instead of failing the request with an error.
return [
    'driver' => 'argon2id',
    'bcrypt' => ['rounds' => 12, 'verify' => false, 'limit' => null],
    'argon' => ['memory' => 65536, 'threads' => 1, 'time' => 4, 'verify' => false],
    'rehash_on_login' => true,
];
