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
use Closure;
use Illuminate\Database\Connection;
use SensitiveParameter;

/**
 * Documents of the public API, on top of the document services of MVP-2: storage, hashing, versions and their
 * authorization are theirs. This adds the public shape and idempotency, recorded in the transaction that creates the rows.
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

        return $this->once($who, 'documents.create', $key, $content, function (Closure $record) use ($who, $stream, $typeLabel, $fileName): void {
            $label = null;
            if ($typeLabel !== null) {
                $found = Locks::decision($this->database, fn (): mixed => $this->database->selectOne('SELECT id FROM document_type_labels WHERE tenant_id = ? AND label = ?', [$who->tenantId, $typeLabel]));
                $label = Row::of($found ?? throw new RequestInvalid('unknown type label'))->string('id');
            }
            $this->intake->createDocument($who, $stream, $fileName, null, $label, fn (StoredVersion $created) => $record(fn (): array => $this->document($who, $created->documentId)));
        });
    }

    /**
     * @param  resource  $stream
     * @return array{replayed: bool, body: array<string, mixed>}
     */
    public function addVersion(ApplicationIdentity $who, string $key, string $documentId, $stream, string $sha256): array
    {
        $content = $this->secrets->hmac('api-idempotency', json_encode([$documentId, $sha256], JSON_THROW_ON_ERROR));

        return $this->once($who, 'documents.add_version', $key, $content, function (Closure $record) use ($who, $documentId, $stream): void {
            $this->intake->addVersion($who, $documentId, $stream, null, fn (StoredVersion $added) => $record(fn (): array => $this->version($who, $added)));
        });
    }

    /**
     * An upload once per key, with no transaction and no lock held while the file is stored:
     * 1. a short decision authorizes and answers a repeat;
     * 2. the document service stores the file outside any transaction;
     * 3. in its final transaction, which authorizes again, the key is claimed and recorded with the rows.
     *
     * @param  Closure(Closure(Closure(): array<string, mixed>): void): void  $store  calls the document service and passes it the recorder
     * @return array{replayed: bool, body: array<string, mixed>}
     */
    private function once(ApplicationIdentity $who, string $operation, string $key, string $content, Closure $store): array
    {
        return $this->idempotency->whileRunning($who, $operation, $key, function () use ($who, $operation, $key, $content, $store): array {
            $stored = Locks::decision($this->database, function () use ($who, $operation, $key, $content): ?array {
                $this->access->require($who, Scope::DocumentsWrite);

                return $this->idempotency->claim($who, $operation, $key, $content);
            });
            if ($stored !== null) {
                return ['replayed' => true, 'body' => $stored];
            }
            $body = [];
            try {
                $store(function (Closure $result) use ($who, $operation, $key, $content, &$body): void {
                    $repeat = $this->idempotency->claim($who, $operation, $key, $content);
                    if ($repeat !== null) {
                        throw new AlreadyRecorded($repeat);
                    }
                    $body = $result();
                    $this->idempotency->store($who, $operation, $key, $content, $body);
                });
            } catch (AlreadyRecorded $done) {
                return ['replayed' => true, 'body' => $done->response];
            }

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
