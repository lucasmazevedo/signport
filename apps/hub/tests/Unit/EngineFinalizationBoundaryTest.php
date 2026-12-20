<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

/**
 * MVP-5 preparation: completion and validation exist in the infrastructure client only. No route, job, command or domain
 * service calls them; the MVP-5 implementation authorization changes this list together with its callers.
 */
it('has no caller of completion or validation in the application yet', function (): void {
    $app = dirname(__DIR__, 2).'/app';
    $callers = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($app, FilesystemIterator::SKIP_DOTS)) as $file) {
        if (preg_match('/(?:->|::)(?:completePreparation|createValidation|getValidation)\s*\(/', (string) file_get_contents((string) $file)) === 1) {
            $callers[] = substr((string) $file, strlen($app) + 1);
        }
    }

    expect($callers)->toBe([]);
});
