<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\Applications\ApplicationAccess;
use App\Domain\Applications\Scope;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\Documents\StoredVersion;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use SensitiveParameter;

/**
 * Documents of the public API, on top of the document services of MVP-2: storage, hashing, versions and their
 * authorization are theirs. This adds the public shape and idempotency, in one transaction with what it creates.
 */
final readonly class ApiDocuments
{
    private const string TIME = "to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";

    public function __construct(
        private Connection $database,
        private ApplicationAccess $access,
        private DocumentIntake $intake,
        private DocumentLibrary $library,
        private Idempotency $idempotency,
        private InstallationSecrets $secrets,
    ) {}

    /**
     * @param  resource  $stream  the whole body, already received and rewound
     * @param  string  $sha256  of those bytes, part of the identity of the content
     * @return array{replayed: bool, body: array<string, mixed>}
     */
    public function create(ApplicationIdentity $who, string $key, $stream, string $sha256, ?string $typeLabel, #[SensitiveParameter] string $fileName): array
    {
        $content = $this->secrets->hmac('api-idempotency', json_encode([$sha256, $typeLabel, $fileName], JSON_THROW_ON_ERROR));

        return Locks::decision($this->database, function () use ($who, $key, $stream, $typeLabel, $fileName, $content): array {
            $this->access->require($who, Scope::DocumentsWrite);
            $stored = $this->idempotency->claim($who, 'documents.create', $key, $content);
            if ($stored !== null) {
                return ['replayed' => true, 'body' => $stored];
            }
            $label = null;
            if ($typeLabel !== null) {
                $found = $this->database->selectOne('SELECT id FROM document_type_labels WHERE tenant_id = ? AND label = ?', [$who->tenantId, $typeLabel]);
                $label = Row::of($found ?? throw new RequestInvalid('unknown type label'))->string('id');
            }
            $version = $this->intake->createDocument($who, $stream, $fileName, null, $label);
            $body = $this->document($who, $version->documentId);
            $this->idempotency->store($who, 'documents.create', $key, $content, $body);

            return ['replayed' => false, 'body' => $body];
        });
    }

    /**
     * @param  resource  $stream
     * @return array{replayed: bool, body: array<string, mixed>}
     */
    public function addVersion(ApplicationIdentity $who, string $key, string $documentId, $stream, string $sha256): array
    {
        $content = $this->secrets->hmac('api-idempotency', json_encode([$documentId, $sha256], JSON_THROW_ON_ERROR));

        return Locks::decision($this->database, function () use ($who, $key, $documentId, $stream, $content): array {
            $this->access->require($who, Scope::DocumentsWrite);
            $stored = $this->idempotency->claim($who, 'documents.add_version', $key, $content);
            if ($stored !== null) {
                return ['replayed' => true, 'body' => $stored];
            }
            $added = $this->intake->addVersion($who, $documentId, $stream);
            $body = $this->version($who, $added);
            $this->idempotency->store($who, 'documents.add_version', $key, $content, $body);

            return ['replayed' => false, 'body' => $body];
        });
    }

    /** @return array<string, mixed> */
    public function find(ApplicationIdentity $who, string $documentId): array
    {
        return Locks::decision($this->database, function () use ($who, $documentId): array {
            // The library authorizes the read (the application's own document, under its locks).
            $this->library->find($who, $documentId);

            return $this->document($who, $documentId);
        });
    }

    /** @return array<string, mixed> the public Document: identifiers and integrity data, never the private file name */
    private function document(ApplicationIdentity $who, string $documentId): array
    {
        $row = Row::of($this->database->selectOne(
            'SELECT d.display_label, '.sprintf(self::TIME, 'd.created_at').' AS created_at, v.id, v.version_number, v.sha256, v.size_bytes, '
            .sprintf(self::TIME, 'v.immutable_at').' AS version_at
             FROM documents d JOIN document_versions v ON v.tenant_id = d.tenant_id AND v.document_id = d.id
             WHERE d.tenant_id = ? AND d.id = ? ORDER BY v.version_number DESC LIMIT 1',
            [$who->tenantId, $documentId],
        ));

        return ['id' => $documentId, 'type_label' => $row->string('display_label'), 'created_at' => $row->string('created_at'),
            'latest_version' => ['id' => $row->string('id'), 'document_id' => $documentId, 'number' => $row->int('version_number'),
                'sha256' => $row->string('sha256'), 'size_bytes' => $row->int('size_bytes'), 'created_at' => $row->string('version_at')]];
    }

    /** @return array<string, mixed> */
    private function version(ApplicationIdentity $who, StoredVersion $added): array
    {
        $row = Row::of($this->database->selectOne(
            'SELECT '.sprintf(self::TIME, 'immutable_at').' AS version_at FROM document_versions WHERE tenant_id = ? AND id = ?',
            [$who->tenantId, $added->version->id],
        ));

        return ['id' => $added->version->id, 'document_id' => $added->documentId, 'number' => $added->version->versionNumber,
            'sha256' => $added->version->sha256, 'size_bytes' => $added->version->sizeBytes, 'created_at' => $row->string('version_at')];
    }
}
