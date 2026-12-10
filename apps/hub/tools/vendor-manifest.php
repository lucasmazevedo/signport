<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Deterministic vendor-tree manifest (plan §6.6, A0S-REV-06). It lives outside vendor/, loads no dependency
// code and fails closed. A matching manifest shows the tree equals the reviewed one; it does not prove
// publisher authenticity.
//
//   php tools/vendor-manifest.php create           <vendor> <sources>
//   php tools/vendor-manifest.php create-generated <vendor> <sources> <generated>
//   php tools/vendor-manifest.php verify           <vendor> <sources> [<generated>]
//
// "sources" is the tree after `composer install --no-plugins --no-scripts --no-autoloader`.
// "generated" holds the entries added or changed by the autoloader dump with the allowlisted plugin.

const HEADER = 'signport-vendor-manifest v1';

function stop(string $message): never
{
    fwrite(STDERR, 'vendor-manifest: '.$message.PHP_EOL);
    exit(1);
}

/** @return array<string, string> path => entry, byte-sorted */
function scan(string $root): array
{
    if (is_link($root) || ! is_dir($root)) {
        stop("not a real directory: $root");
    }
    $entries = [];
    $stack = [''];
    while ($stack !== []) {
        $relative = array_pop($stack);
        $directory = $relative === '' ? $root : "$root/$relative";
        $names = scandir($directory);
        if ($names === false) {
            stop("unreadable directory: $relative");
        }
        foreach ($names as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $path = $relative === '' ? $name : "$relative/$name";
            if (preg_match('/\A[^\x00-\x1F\x7F]+\z/u', $path) !== 1) {
                stop('unsafe or non-UTF-8 name under '.($relative === '' ? '.' : $relative));
            }
            $full = "$root/$path";
            $stat = lstat($full);
            if ($stat === false) {
                stop("cannot stat: $path");
            }
            $type = $stat['mode'] & 0170000;
            if ($type !== 0120000 && ($stat['mode'] & 07002) !== 0) {
                stop("set-id, sticky or world-writable entry: $path");
            }
            if ($type === 0040000) {
                $entries[$path] = 'D';
                $stack[] = $path;
            } elseif ($type === 0100000) {
                if ($stat['nlink'] > 1) {
                    stop("multiply linked file: $path");
                }
                $hash = hash_file('sha256', $full);
                if ($hash === false) {
                    stop("unreadable file: $path");
                }
                $entries[$path] = 'F '.(($stat['mode'] & 0111) !== 0 ? 'x' : '-')." $hash {$stat['size']}";
            } elseif ($type === 0120000) {
                $target = (string) readlink($full);
                $resolved = realpath($full);
                if (str_starts_with($target, '/') || $resolved === false || ! str_starts_with($resolved, realpath($root).'/')) {
                    stop("symlink leaves the tree or dangles: $path");
                }
                $entries[$path] = "L $target";
            } else {
                stop("special file: $path");
            }
        }
    }
    ksort($entries, SORT_STRING);

    return $entries;
}

/** @param array<string, string> $entries */
function write(string $file, array $entries): void
{
    $text = HEADER."\n";
    foreach ($entries as $path => $entry) {
        $text .= "$path\t$entry\n";
    }
    if (file_put_contents($file, $text) === false) {
        stop("cannot write $file");
    }
}

/** @return array<string, string> */
function read(string $file): array
{
    $text = file_get_contents($file);
    if ($text === false) {
        stop("cannot read $file");
    }
    $lines = explode("\n", $text);
    if (array_shift($lines) !== HEADER || array_pop($lines) !== '') {
        stop("bad header or missing final newline: $file");
    }
    $entries = [];
    foreach ($lines as $line) {
        $parts = explode("\t", $line);
        if (count($parts) !== 2 || isset($entries[$parts[0]]) || str_starts_with($parts[0], '/')
            || in_array('..', explode('/', $parts[0]), true)) {
            stop("bad, duplicate or unsafe line in $file");
        }
        $entries[$parts[0]] = $parts[1];
    }

    return $entries;
}

$arguments = array_slice($argv, 1);
$command = array_shift($arguments);

if ($command === 'create' && count($arguments) === 2) {
    write($arguments[1], scan($arguments[0]));
} elseif ($command === 'create-generated' && count($arguments) === 3) {
    $sources = read($arguments[1]);
    $tree = scan($arguments[0]);
    if (array_diff_key($sources, $tree) !== []) {
        stop('files of the reviewed sources were removed by generation');
    }
    write($arguments[2], array_filter($tree, fn (string $entry, string $path): bool => ($sources[$path] ?? null) !== $entry, ARRAY_FILTER_USE_BOTH));
} elseif ($command === 'verify' && (count($arguments) === 2 || count($arguments) === 3)) {
    $expected = read($arguments[1]);
    if (isset($arguments[2])) {
        $expected = array_replace($expected, read($arguments[2]));
    }
    $tree = scan($arguments[0]);
    $problems = [];
    foreach (array_diff_key($expected, $tree) as $path => $_) {
        $problems[] = "missing $path";
    }
    foreach ($tree as $path => $entry) {
        if (! isset($expected[$path])) {
            $problems[] = "unexpected $path";
        } elseif ($expected[$path] !== $entry) {
            $problems[] = "changed $path";
        }
    }
    if ($problems !== []) {
        fwrite(STDERR, implode(PHP_EOL, array_slice($problems, 0, 20)).PHP_EOL);
        stop(count($problems).' difference(s) from the reviewed manifest');
    }
    echo 'vendor tree matches the reviewed manifest ('.count($tree)." entries)\n";
} else {
    stop('usage: create <vendor> <sources> | create-generated <vendor> <sources> <generated> | verify <vendor> <sources> [<generated>]');
}
