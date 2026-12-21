<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** A signing request on a version of the document, as the state recorded by the signing domain (nothing is invented). */
final readonly class RequestInfo
{
    public function __construct(public int $versionNumber, public string $status, public string $id = '', public bool $signed = false) {}
}
