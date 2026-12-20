<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** A document, every version (newest first) and the signing requests recorded against them. */
final readonly class DocumentDetail
{
    /**
     * @param  list<VersionInfo>  $versions
     * @param  list<RequestInfo>  $requests
     */
    public function __construct(public DocumentSummary $document, public array $versions, public array $requests) {}
}
