<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Tests\Support\Hub;

// Ways in which the keyring stops being able to answer (plan §14.2).
dataset('unreadable', [
    'generation missing' => [fn (Hub $hub) => unlink($hub->keyring('generation'))],
    'generation corrupt' => [fn (Hub $hub) => file_put_contents($hub->keyring('generation'), '{"generation":1}')],
    'generation unreadable' => [fn (Hub $hub) => chmod($hub->keyring('generation'), 0)],
    'revoked/ unreadable' => [fn (Hub $hub) => chmod($hub->keyring('revoked'), 0)],
    'revoked/ not searchable' => [fn (Hub $hub) => chmod($hub->keyring('revoked'), 0o600)],
    'revoked/ missing' => [fn (Hub $hub) => rmdir($hub->keyring('revoked'))],
    'revoked/ a file' => [fn (Hub $hub) => [rmdir($hub->keyring('revoked')), touch($hub->keyring('revoked')), chmod($hub->keyring('revoked'), 0o600)]],
    'revoked/ a link' => [fn (Hub $hub) => [rename($hub->keyring('revoked'), $hub->path('elsewhere')), symlink($hub->path('elsewhere'), $hub->keyring('revoked'))]],
    'tombstone empty' => [fn (Hub $hub, string $kid) => [touch($hub->keyring("revoked/$kid")), chmod($hub->keyring("revoked/$kid"), 0o600)]],
    'tombstone a dangling link' => [fn (Hub $hub, string $kid) => symlink('/nonexistent', $hub->keyring("revoked/$kid"))],
    'keyring a link' => [fn (Hub $hub) => [rename($hub->path('keyring'), $hub->path('elsewhere')), symlink($hub->path('elsewhere'), $hub->path('keyring'))]],
    'keyring open to others' => [fn (Hub $hub) => chmod($hub->path('keyring'), 0o777)],
    'turnstile missing' => [fn (Hub $hub) => unlink($hub->keyring('.turnstile'))],
    'lock missing' => [fn (Hub $hub) => unlink($hub->keyring('.lock'))],
    'keyring missing' => [fn (Hub $hub) => rename($hub->path('keyring'), $hub->path('elsewhere'))],
]);
