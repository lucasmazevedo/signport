<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

it('passes the committed lock and rejects a licence outside the allowlist', function (): void {
    $tool = dirname(__DIR__, 2).'/tools/check-licenses.php';
    $run = function (?string $lock) use ($tool): int {
        exec(PHP_BINARY.' '.escapeshellarg($tool).($lock === null ? '' : ' '.escapeshellarg($lock)).' 2>&1', $out, $status);

        return $status;
    };
    $file = tempnam(sys_get_temp_dir(), 'lock');
    file_put_contents($file, json_encode(['packages' => [['name' => 'x/y', 'license' => ['GPL-2.0-only']]], 'packages-dev' => []]));

    expect($run(null))->toBe(0)->and($run($file))->toBe(1);
    unlink($file);
});
