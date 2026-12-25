<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

/**
 * MVP-5: completion and validation are called only by the finalization adapter, and nothing in the application uses the
 * adapter yet. The increment that persists the expectations and binds it changes these lists.
 */
it('calls completion and validation only from the adapter, which nothing uses yet', function (): void {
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

    expect($callers)->toBe([$adapter])->and($users)->toBe([]);
});
