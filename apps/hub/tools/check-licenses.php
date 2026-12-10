<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Licence gate over composer.lock (plan §6.1, §6.6): every locked package must offer at least one licence
// compatible with distributing the Hub under AGPL-3.0-or-later. For "A OR B" declarations Composer lists
// each alternative, and the permissive one is elected.

const ALLOWED = ['MIT', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', 'ISC'];

$lock = json_decode((string) file_get_contents($argv[1] ?? __DIR__.'/../composer.lock'), true, 64, JSON_THROW_ON_ERROR);
$packages = [];
foreach (['packages', 'packages-dev'] as $section) {
    if (! is_array($lock) || ! is_array($lock[$section] ?? null)) {
        fwrite(STDERR, "licence gate failed: composer.lock has no $section".PHP_EOL);
        exit(1);
    }
    array_push($packages, ...array_values($lock[$section]));
}
$counts = [];
$bad = [];
foreach ($packages as $package) {
    $name = is_array($package) && is_string($package['name'] ?? null) ? $package['name'] : 'unnamed';
    $declared = is_array($package) && is_array($package['license'] ?? null) ? array_filter($package['license'], 'is_string') : [];
    $elected = array_values(array_intersect($declared, ALLOWED));
    if ($elected === []) {
        $bad[] = $name.' ('.($declared === [] ? 'none' : implode(', ', $declared)).')';
    } else {
        $counts[$elected[0]] = ($counts[$elected[0]] ?? 0) + 1;
    }
}
if ($packages === [] || $bad !== []) {
    fwrite(STDERR, 'licence gate failed: '.implode('; ', $bad).PHP_EOL);
    exit(1);
}
ksort($counts);
echo count($packages).' packages: '.json_encode($counts).PHP_EOL;
