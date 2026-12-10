<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Tests\Support\Schemas;

/**
 * AC-42 / S-4b: Opis gives the verdict the canonical fixtures declare (the Protocol suite checks the same
 * fixtures with AJV), over the exact final schemas, resolved offline.
 */
function patched(mixed $document, array $operations): mixed
{
    $out = unserialize(serialize($document));
    foreach ($operations as $operation) {
        $tokens = array_map(
            fn (string $t): string => str_replace(['~1', '~0'], ['/', '~'], $t),
            array_slice(explode('/', $operation->path), 1),
        );
        $holder = (object) ['root' => $out];
        $parent = &$holder->root;
        $last = array_pop($tokens);
        foreach ($tokens as $token) {
            if (is_array($parent)) {
                $parent = &$parent[(int) $token];
            } else {
                $parent = &$parent->{$token};
            }
        }
        if (is_array($parent)) {
            $key = $last === '-' ? count($parent) : (int) $last;
            match ($operation->op) {
                'add' => array_splice($parent, $key, 0, [$operation->value]),
                'replace' => $parent[$key] = $operation->value,
                'remove' => array_splice($parent, $key, 1),
            };
        } else {
            if ($operation->op === 'remove') {
                unset($parent->{$last});
            } else {
                $parent->{$last} = $operation->value;
            }
        }
        unset($parent);
        $out = $holder->root;
    }

    return $out;
}

it('agrees with every canonical fixture verdict', function (): void {
    $validator = Schemas::validator();
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(Schemas::protocolPath('fixtures'), FilesystemIterator::SKIP_DOTS));
    $checked = 0;
    $wrong = [];

    foreach ($iterator as $file) {
        if (! str_ends_with($file->getFilename(), '.cases.json')) {
            continue;
        }
        $suite = json_decode((string) file_get_contents($file->getPathname()), false, 512, JSON_THROW_ON_ERROR);
        $cases = [];
        foreach ($suite->valid as $case) {
            $cases[] = [$case->name, $case->data, true];
        }
        foreach ($suite->invalid as $case) {
            $data = property_exists($case, 'data') ? $case->data : patched($suite->valid[$case->base]->data, $case->patch);
            $cases[] = [$case->name, $data, false];
        }
        foreach ($cases as [$name, $data, $expected]) {
            $checked++;
            if ($validator->validate($data, $suite->schema)->isValid() !== $expected) {
                $wrong[] = $file->getFilename().': '.$name;
            }
        }
    }

    expect($wrong)->toBe([])->and($checked)->toBeGreaterThanOrEqual(276);
});

it('refuses to resolve a schema outside the local protocol directory', function (): void {
    Schemas::validator()->validate('x', 'https://example.invalid/schemas/v1/unknown.schema.json');
})->throws(RuntimeException::class, 'Schema not found');
