<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\ErrorCode;
use Tests\Support\Schemas;

it('matches the registry status and retryable default for every emitted code', function (): void {
    $registry = json_decode((string) file_get_contents(Schemas::protocolPath('errors/registry.json')), true, 512, JSON_THROW_ON_ERROR);
    $byCode = array_column($registry['errors'], null, 'code');

    foreach (ErrorCode::cases() as $code) {
        $entry = $byCode[$code->value];
        expect($entry['surfaces'])->toContain('hub')
            ->and($entry['http_status'])->toBe($code->status())
            ->and($entry['retryable'])->toBe($code->retryable());
    }
});

it('renders schema-valid HttpError bodies', function (): void {
    $response = $this->get('/does-not-exist');
    $body = json_decode((string) $response->getContent(), false, 512, JSON_THROW_ON_ERROR);

    $result = Schemas::validator()->validate($body, Schemas::BASE.'v1/errors.schema.json#/$defs/HttpError');

    expect($result->isValid())->toBeTrue();
});
