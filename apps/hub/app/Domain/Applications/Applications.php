<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use Illuminate\Database\UniqueConstraintViolationException;

/**
 * Integration applications of a workspace. Every query carries the tenant of the signed-in developer; an application of
 * another tenant is answered as one that does not exist. The environment is always sandbox (also a database check).
 */
final readonly class Applications
{
    public const int MAX_PER_TENANT = 10;

    private const string TIME = "to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";

    public function __construct(private Connection $database, private AuditRecorder $audit, private DeveloperAccess $access) {}

    /** @return list<array{id: string, name: string, description: ?string, status: string, environment: string, created_at: string, usable_credentials: int}> */
    public function list(string $tenantId): array
    {
        $rows = $this->database->select(
            'SELECT a.id, a.name, a.description, a.status, a.environment, '.sprintf(self::TIME, 'a.created_at').' AS created_at,
                    (SELECT count(*) FROM application_credentials c WHERE c.application_id = a.id AND c.status = \'active\'
                       AND (c.expires_at IS NULL OR c.expires_at > now()))::int AS usable_credentials
             FROM applications a WHERE a.tenant_id = ? ORDER BY a.created_at DESC, a.id DESC',
            [$tenantId],
        );

        return array_values(array_map(static function (mixed $row): array {
            $found = Row::of($row);

            return ['id' => $found->string('id'), 'name' => $found->string('name'), 'description' => $found->nullableString('description'),
                'status' => $found->string('status'), 'environment' => $found->string('environment'), 'created_at' => $found->string('created_at'),
                'usable_credentials' => $found->int('usable_credentials')];
        }, $rows));
    }

    /** @return array{id: string, name: string, description: ?string, status: string, environment: string, created_at: string, updated_at: string, return_urls: list<string>}|null */
    public function find(string $tenantId, string $applicationId): ?array
    {
        $row = $this->database->selectOne(
            'SELECT id, name, description, status, environment, '.sprintf(self::TIME, 'created_at').' AS created_at, '.sprintf(self::TIME, 'updated_at').' AS updated_at
             FROM applications WHERE tenant_id = ? AND id = ?',
            [$tenantId, $applicationId],
        );
        if ($row === null) {
            return null;
        }
        $found = Row::of($row);
        $urls = $this->database->select('SELECT url FROM application_return_urls WHERE tenant_id = ? AND application_id = ? ORDER BY created_at, id', [$tenantId, $applicationId]);

        return ['id' => $found->string('id'), 'name' => $found->string('name'), 'description' => $found->nullableString('description'),
            'status' => $found->string('status'), 'environment' => $found->string('environment'), 'created_at' => $found->string('created_at'),
            'updated_at' => $found->string('updated_at'),
            'return_urls' => array_values(array_map(static fn (mixed $u): string => Row::of($u)->string('url'), $urls))];
    }

    /** @param list<string> $returnUrls @throws ApplicationInvalid */
    public function create(DeveloperContext $context, string $name, string $description, array $returnUrls): string
    {
        $name = self::name($name);
        $description = self::description($description);
        $urls = ReturnUrls::normalize($returnUrls);

        try {
            return $this->database->transaction(function () use ($context, $name, $description, $urls): string {
                // The tenant row serializes creations, so the cap holds under concurrency.
                $this->access->requireStill($context, serializeWorkspace: true);
                $count = Row::of($this->database->selectOne('SELECT count(*)::int AS n FROM applications WHERE tenant_id = ? AND status = \'active\'', [$context->tenantId]))->int('n');
                if ($count >= self::MAX_PER_TENANT) {
                    throw new ApplicationInvalid(['name' => 'O limite de '.self::MAX_PER_TENANT.' aplicações do espaço foi atingido.']);
                }
                $id = Row::of($this->database->selectOne(
                    'INSERT INTO applications (tenant_id, name, description, created_by_user_id) VALUES (?, ?, ?, ?) RETURNING id',
                    [$context->tenantId, $name, $description === '' ? null : $description, $context->userId],
                ))->string('id');
                $this->insertUrls($context->tenantId, $id, $urls);
                $this->audit->record(AuditEvent::ApplicationCreated, ActorType::User, $id, actorId: $context->userId, tenantId: $context->tenantId);

                return $id;
            });
        } catch (UniqueConstraintViolationException) {
            throw new ApplicationInvalid(['name' => 'Já existe uma aplicação com este nome.']);
        }
    }

    /**
     * @param  list<string>  $returnUrls
     *
     * @throws ApplicationInvalid
     * @throws DomainRefused not found, or disabled
     */
    public function update(DeveloperContext $context, string $applicationId, string $name, string $description, array $returnUrls): void
    {
        $name = self::name($name);
        $description = self::description($description);
        $urls = ReturnUrls::normalize($returnUrls);

        try {
            $this->database->transaction(function () use ($context, $applicationId, $name, $description, $urls): void {
                $this->access->requireStill($context);
                $locked = $this->database->selectOne(
                    'SELECT status FROM applications WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE',
                    [$context->tenantId, $applicationId],
                );
                if ($locked === null) {
                    throw DomainRefused::notFound();
                }
                if (Row::of($locked)->string('status') !== 'active') {
                    throw DomainRefused::conflict('a disabled application is not changed');
                }
                $this->database->update(
                    'UPDATE applications SET name = ?, description = ?, updated_at = now() WHERE tenant_id = ? AND id = ?',
                    [$name, $description === '' ? null : $description, $context->tenantId, $applicationId],
                );
                $this->database->delete('DELETE FROM application_return_urls WHERE tenant_id = ? AND application_id = ?', [$context->tenantId, $applicationId]);
                $this->insertUrls($context->tenantId, $applicationId, $urls);
                $this->audit->record(AuditEvent::ApplicationUpdated, ActorType::User, $applicationId, actorId: $context->userId, tenantId: $context->tenantId);
            });
        } catch (UniqueConstraintViolationException) {
            throw new ApplicationInvalid(['name' => 'Já existe uma aplicação com este nome.']);
        }
    }

    /** Disables an application for good and revokes every credential it has, in one transaction. @throws DomainRefused */
    public function disable(DeveloperContext $context, string $applicationId): void
    {
        $this->database->transaction(function () use ($context, $applicationId): void {
            $this->access->requireStill($context);
            $locked = $this->database->selectOne('SELECT status FROM applications WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$context->tenantId, $applicationId]);
            if ($locked === null) {
                throw DomainRefused::notFound();
            }
            if (Row::of($locked)->string('status') === 'disabled') {
                return;
            }
            $revoked = $this->database->update(
                "UPDATE application_credentials SET status = 'revoked', revoked_at = now(), revoked_by_user_id = ?
                 WHERE tenant_id = ? AND application_id = ? AND status = 'active'",
                [$context->userId, $context->tenantId, $applicationId],
            );
            $this->database->update("UPDATE applications SET status = 'disabled', updated_at = now() WHERE tenant_id = ? AND id = ?", [$context->tenantId, $applicationId]);
            $this->audit->record(AuditEvent::ApplicationDisabled, ActorType::User, $applicationId, ['count' => $revoked], actorId: $context->userId, tenantId: $context->tenantId);
        });
    }

    /** @param list<string> $urls */
    private function insertUrls(string $tenantId, string $applicationId, array $urls): void
    {
        foreach ($urls as $url) {
            $this->database->insert('INSERT INTO application_return_urls (tenant_id, application_id, url) VALUES (?, ?, ?)', [$tenantId, $applicationId, $url]);
        }
    }

    /** @throws ApplicationInvalid */
    public static function name(string $value): string
    {
        $name = trim($value);
        if (preg_match('//u', $name) !== 1 || mb_strlen($name) < 1 || mb_strlen($name) > 80 || preg_match('/[\x00-\x1f\x7f]/', $name) === 1) {
            throw new ApplicationInvalid(['name' => 'Informe um nome com até 80 caracteres.']);
        }

        return $name;
    }

    /** @throws ApplicationInvalid */
    public static function description(string $value): string
    {
        $text = trim($value);
        if ($text !== '' && (preg_match('//u', $text) !== 1 || mb_strlen($text) > 200 || preg_match('/[\x00-\x1f\x7f]/', $text) === 1)) {
            throw new ApplicationInvalid(['description' => 'Use até 200 caracteres, em uma linha.']);
        }

        return $text;
    }
}
