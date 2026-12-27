<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

/**
 * MVP-5: completion and validation are called only by the finalization adapter, and only the provider names it: its one
 * binding is behind the laboratory switch (ADR-0024, tests/Integration/FinalizationBindingTest.php).
 */
it('calls completion and validation only from the adapter, which only the provider binds', function (): void {
    $app = dirname(__DIR__, 2).'/app';
    $adapter = 'Infrastructure/Engine/EngineFinalizationAdapter.php';
    $callers = [];
    $users = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($app, FilesystemIterator::SKIP_DOTS)) as $file) {
        $name = substr((string) $file, strlen($app) + 1);
        $source = (string) file_get_contents((string) $file);
        if (preg_match('/(?:->|::)(?:completePreparation|createValidation|getValidation)\s*\(/', $source) === 1) {
            $callers[] = $name;
        }
        if ($name !== $adapter && str_contains($source, 'EngineFinalizationAdapter')) {
            $users[] = $name;
        }
    }

    expect($callers)->toBe([$adapter])->and($users)->toBe(['Providers/SignPortServiceProvider.php']);
});
