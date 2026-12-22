<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Accounts\AccountService;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Signatures\InvitationDelivery;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SentRequests;
use App\Domain\Tenancy\Actor;
use Illuminate\Support\Facades\DB;

/** Two verified synthetic people with workspaces: Ana owns a document with two versions and invites others to sign it. */
final class Invited
{
    public const string PASSWORD = 'synthetic correct horse battery';

    private function __construct(
        public readonly string $ana,
        public readonly string $bia,
        public readonly Actor $owner,
        public readonly string $document,
        public readonly string $version,
    ) {}

    public static function people(): self
    {
        $accounts = app(AccountService::class);
        $ana = $accounts->createVerified('Ana Teste', 'ana@example.test', self::PASSWORD);
        $bia = $accounts->createVerified('Bia Teste', 'bia@example.test', self::PASSWORD);
        $owner = new Actor((string) DB::table('tenants')->where('owner_user_id', $ana)->value('id'), $ana);
        $intake = app(DocumentIntake::class);
        $document = $intake->createDocument($owner, Streams::of(Streams::pdf(2_000, 'v1')), 'Contrato.pdf');
        $intake->addVersion($owner, $document->documentId, Streams::of(Streams::pdf(2_000, 'v2')));

        return new self($ana, $bia, $owner, $document->documentId, $document->version->id);
    }

    /** Ana invites an address to sign version 1, and the e-mail's link is made. @return array{string, string} request, token */
    public function invite(string $email = 'bia@example.test', int $days = 7): array
    {
        $id = app(SentRequests::class)->invite($this->owner, $this->document, 1, $email, Purpose::DocumentSignature, $days);

        return [$id, $this->link($id)];
    }

    /** A new delivery of the invitation: the token of its link. */
    public function link(string $requestId): string
    {
        $delivery = app(InvitationDelivery::class)->deliver($this->owner->tenantId, $requestId);

        return self::token($delivery['url'] ?? '');
    }

    public static function token(string $url): string
    {
        return substr($url, (int) strpos($url, '#t=') + 3);
    }

    /** Ends the deadline of a request, which no command and no statement otherwise can. */
    public static function expire(string $requestId): void
    {
        DB::unprepared('ALTER TABLE application_signing_requests DISABLE TRIGGER USER');
        DB::update("UPDATE application_signing_requests SET created_at = clock_timestamp() - interval '2 days', expires_at = clock_timestamp() - interval '1 second' WHERE request_id = ?", [$requestId]);
        DB::unprepared('ALTER TABLE application_signing_requests ENABLE TRIGGER USER');
    }
}
