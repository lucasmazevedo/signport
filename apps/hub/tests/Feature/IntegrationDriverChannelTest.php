<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

/*
 * The command channel of tests/Support/integration-hub.php, driven as tests/integration/p2_signing.py drives it: a
 * command that fails is one JSON line of controlled words, then the process ends. These fail before any database use.
 */
it('answers a failed command with one framed line and ends', function (string $line, string $stage, string $exception) {
    $process = proc_open(
        [PHP_BINARY, base_path('tests/Support/integration-hub.php')],
        [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
        $pipes,
        base_path(),
        ['PATH' => (string) getenv('PATH'), 'APP_ENV' => 'testing', 'SIGNPORT_OPERATING_MODE' => 'testing', 'LOG_LEVEL' => 'emergency'],
    );
    assert($process !== false);
    fwrite($pipes[0], "$line\n");
    // A second command is never read: nothing is assumed about the state a failure leaves.
    fwrite($pipes[0], "$line\n");
    fclose($pipes[0]);
    $output = (string) stream_get_contents($pipes[1]);
    $errors = (string) stream_get_contents($pipes[2]);

    expect(proc_close($process))->toBe(1)
        ->and($output)->toBe(json_encode(['failure' => ['stage' => $stage, 'code' => 'unexpected_exception', 'exception' => $exception]])."\n")
        ->and($output.$errors)->not->toContain('synthetic-secret');
})->with([
    'a line that is not JSON' => ['synthetic-secret', 'command', 'JsonException'],
    'an unknown operation' => ['{"op":"synthetic-secret"}', 'command', 'InvalidArgumentException'],
    'an exception inside a command' => ['{"op":"authorize","pdf":"/synthetic-secret"}', 'document_version', 'ErrorException'],
]);
