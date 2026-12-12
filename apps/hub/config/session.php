<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// The web session of the signer (plan §7.1, §18.2.1). Server-side, short, HTTPS only, never sent cross-site.
return [
    'driver' => 'signport',
    'table' => 'sessions',
    'connection' => null,
    'lifetime' => 30,
    'expire_on_close' => true,
    'encrypt' => false,
    'lottery' => [2, 100],
    'cookie' => 'signport_session',
    'path' => '/',
    'domain' => null,
    'secure' => true,
    'http_only' => true,
    'same_site' => 'strict',
    'partitioned' => false,
];
