<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// For a reused vendor/ tree: what is installed is exactly what composer.lock names, same versions and source
// references. Loads no dependency code and fails closed. The tree itself is checked by vendor-manifest.php.
//
//   php tools/check-installed.php <composer.lock> <vendor/composer/installed.json>

function refuse(string $message): never
{
    fwrite(STDERR, 'check-installed: '.$message.PHP_EOL);
    exit(1);
}

/** @return array<mixed> */
function document(string $file): array
{
    $decoded = json_decode((string) @file_get_contents($file), true, 64);

    return is_array($decoded) ? $decoded : refuse("cannot read $file");
}

/**
 * @param  array<mixed>  $packages
 * @return array<string, string>
 */
function identities(array $packages): array
{
    $identities = [];
    foreach ($packages as $package) {
        if (! is_array($package) || ! is_string($package['name'] ?? null) || ! is_string($package['version'] ?? null)
            || isset($identities[$package['name']])) {
            refuse('unreadable or repeated package entry');
        }
        $dist = is_array($package['dist'] ?? null) ? $package['dist'] : [];
        $source = is_array($package['source'] ?? null) ? $package['source'] : [];
        $identities[$package['name']] = json_encode(
            [$package['version'], $dist['reference'] ?? null, $source['reference'] ?? null], JSON_THROW_ON_ERROR);
    }
    ksort($identities, SORT_STRING);

    return $identities;
}

if ($argc !== 3) {
    refuse('usage: check-installed.php <composer.lock> <installed.json>');
}
$lock = document($argv[1]);
$installed = document($argv[2]);
if (! is_array($lock['packages'] ?? null) || ! is_array($lock['packages-dev'] ?? null) || ! is_array($installed['packages'] ?? null)) {
    refuse('missing package list');
}
$locked = identities(array_merge(array_values($lock['packages']), array_values($lock['packages-dev'])));
if ($locked === [] || $locked !== identities($installed['packages'])) {
    $names = array_keys(array_diff_assoc($locked, identities($installed['packages']))
        + array_diff_assoc(identities($installed['packages']), $locked));
    refuse('installed packages differ from composer.lock: '.implode(', ', array_slice($names, 0, 10)));
}
echo 'installed packages equal composer.lock ('.count($locked).')'.PHP_EOL;
