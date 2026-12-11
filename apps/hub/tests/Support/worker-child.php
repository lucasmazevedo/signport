<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\IdentityUnavailable;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;

// A worker process that keeps its keyring, and so its cached key, across decisions, as a server worker does.
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
$keyring = $app->make(SigningKeyring::class);
while (($line = fgets(STDIN)) !== false) {
    [$request, $kid] = explode(' ', trim($line)) + [1 => ''];
    try {
        $answer = $keyring->decide(function (SigningKeyring $keys) use ($request, $kid): string {
            if ($request === 'hold') {
                fwrite(STDOUT, "held\n");
                fgets(STDIN);
            }

            return match ($request) {
                'sign', 'hold' => $keys->signingKey()->kid,
                'verify' => $keys->verificationKey($kid) === null ? 'untrusted' : 'trusted',
                default => throw new LogicException($request),
            };
        });
    } catch (KeyringUnavailable|IdentityUnavailable $problem) {
        $answer = 'unavailable: '.$problem->getMessage();
    }
    fwrite(STDOUT, "$answer\n");
}
