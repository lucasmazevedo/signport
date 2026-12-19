<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Documents\ApplicationDocumentPolicy;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\DocumentOperation;
use App\Domain\DomainRefused;
use Illuminate\Database\Connection;

/**
 * Stands in for the policy that MVP-3 binds: an application owns the documents it created, nothing else. It records
 * what the services asked and at which transaction level, so a test can prove the checks run inside the transaction.
 */
final class FakeApplicationDocumentPolicy implements ApplicationDocumentPolicy
{
    /** @var list<array{string, string, ?string, int, string}> */
    public array $calls = [];

    /** @var array<string, string> document id => application id */
    public array $owned = [];

    public function __construct(public bool $ownership = true, public bool $failOnCreated = false, public ?string $linkTable = null) {}

    public function authorize(Connection $database, ApplicationIdentity $application, DocumentOperation $operation, ?string $documentId): void
    {
        $this->calls[] = [$operation->value, $application->applicationId, $documentId, $database->transactionLevel(), $application->credentialId];
        if ($this->ownership && $operation !== DocumentOperation::Create && ($this->owned[(string) $documentId] ?? null) !== $application->applicationId) {
            throw DomainRefused::notFound();
        }
    }

    public function created(Connection $database, ApplicationIdentity $application, string $documentId): void
    {
        if ($this->failOnCreated) {
            throw DomainRefused::conflict('the link could not be written');
        }
        $this->owned[$documentId] = $application->applicationId;
        if ($this->linkTable !== null) {
            $database->insert("INSERT INTO {$this->linkTable} (document_id, application_id) VALUES (?, ?)", [$documentId, $application->applicationId]);
        }
    }
}
