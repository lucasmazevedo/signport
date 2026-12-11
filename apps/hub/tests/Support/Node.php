<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use RuntimeException;

/** Runs the cross-language peer with the pinned Node. A missing Node or dependency fails; it never skips. */
final class Node
{
    /**
     * @param  list<array<string, mixed>>  $requests
     * @return list<mixed>
     */
    public static function ask(string $mode, array $requests): array
    {
        $input = tmpfile();
        foreach ($requests as $request) {
            fwrite($input, json_encode($request, JSON_THROW_ON_ERROR)."\n");
        }
        rewind($input);
        $output = tmpfile();
        $errors = tmpfile();
        $process = proc_open(
            [getenv('SIGNPORT_NODE') ?: 'node', dirname(__DIR__).'/CrossLanguage/peer.mjs', $mode],
            [0 => $input, 1 => $output, 2 => $errors],
            $pipes,
        );
        $status = $process === false ? -1 : proc_close($process);
        rewind($errors);
        if ($status !== 0) {
            throw new RuntimeException('Node peer failed: '.stream_get_contents($errors));
        }
        rewind($output);
        $answers = [];
        while (($line = fgets($output)) !== false) {
            $answers[] = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
        }

        return count($answers) === count($requests) ? $answers : throw new RuntimeException('Node peer answered partially');
    }
}
