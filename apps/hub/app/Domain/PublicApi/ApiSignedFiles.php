<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\Finalization\ResultRef;
use App\Domain\Finalization\SignedResult;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/** The public description of a published signed file: size, digest and time. Never where it is stored. */
final readonly class ApiSignedFiles
{
    public function __construct(private Connection $database) {}

    /** @return array{content_type: string, size_bytes: int, sha256: string, published_at: string}|null */
    public function describe(ResultRef $ref, SignedResult $view): ?array
    {
        if (! $view->signedAvailable || $view->publishedAt === null) {
            return null;
        }
        $row = $this->database->selectOne(
            'SELECT a.sha256, a.size_bytes FROM signing_requests r JOIN signed_artifacts a ON a.tenant_id = r.tenant_id AND a.published_at IS NOT NULL '
            ."JOIN signing_attempts s ON s.tenant_id = a.tenant_id AND s.id = a.attempt_id AND s.signing_request_id = r.id AND s.status = 'signed' "
            ."WHERE r.tenant_id = ? AND r.id = ? AND r.status = 'closed'",
            [$ref->tenantId, $ref->requestId],
        );
        if ($row === null) {
            return null;
        }
        $found = Row::of($row);

        return ['content_type' => 'application/pdf', 'size_bytes' => $found->int('size_bytes'), 'sha256' => $found->string('sha256'), 'published_at' => $view->publishedAt];
    }
}
