<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\DomainRefused;
use App\Domain\Engine\EngineDispatcher;
use App\Domain\Engine\StartAttempt;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\LocalAuthorization\AttemptSigner;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\CertificateRefused;
use Illuminate\Database\Connection;
use SensitiveParameter;
use Throwable;

/**
 * The two steps of a signature that the signer's page asks of the Hub besides consent and issuance (ADR-0023): start the
 * attempt with the selected certificate, and hand over the raw signature. The signer is the session's user; the tenant,
 * the origin and every binding are the Hub's. Development and testing only: the routes are those of the selection.
 */
final readonly class BrowserSigning
{
    private const string UUID = '/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/';

    public function __construct(
        private Connection $database,
        private InstallationIdentity $identity,
        private BrowserSelection $selection,
        private StartAttempt $attempts,
        private EngineDispatcher $dispatcher,
        private AttemptSigner $signers,
        private ResultAdmission $results,
    ) {}

    /**
     * @param  list<string>  $chainDerBase64
     * @return string the attempt id
     *
     * @throws DomainRefused
     * @throws CertificateRefused
     */
    public function start(string $userId, string $requestId, string $certificateDerBase64, array $chainDerBase64): string
    {
        if (preg_match(self::UUID, $requestId) !== 1) {
            throw DomainRefused::notFound();
        }
        $found = $this->database->selectOne(
            'SELECT r.tenant_id FROM signing_requests r JOIN tenant_memberships m ON m.tenant_id = r.tenant_id AND m.id = r.signer_membership_id '
            .'WHERE r.id = ? AND m.user_id = ?',
            [$requestId, $userId],
        ) ?? throw DomainRefused::notFound();
        // StartAttempt also serves requests without a selection; a page never does. Once one was accepted, the record
        // stays, so a withdrawal between here and the reservation is refused there.
        if (! $this->selection->accepted($userId, $requestId)) {
            throw DomainRefused::conflict('the request has no accepted selection');
        }

        $tenantId = Row::of($found)->string('tenant_id');
        $attemptId = $this->attempts->start(new Actor($tenantId, $userId), $requestId, $certificateDerBase64,
            $chainDerBase64, $this->identity->current()->issuerOrigin);
        // The attempt is committed. One send here, so the page need not wait for the next pass; anything unresolved,
        // failures included, stays with its reservation for `signport:reconcile`.
        try {
            $this->dispatcher->create($tenantId, $attemptId, 1);
        } catch (Throwable $failure) {
            report($failure);
        }

        return $attemptId;
    }

    /**
     * @return bool false when the same bytes had already been received
     *
     * @throws DomainRefused
     */
    public function submit(string $userId, string $attemptId, string $certificateSha256, #[SensitiveParameter] string $signature): bool
    {
        if (preg_match(self::UUID, $attemptId) !== 1) {
            throw DomainRefused::notFound();
        }
        $tenantId = $this->signers->of($userId, $attemptId)[0];
        // The certificate of an attempt never changes, so it needs no lock here.
        $bound = Row::of($this->database->selectOne('SELECT certificate_sha256 FROM signing_attempts WHERE tenant_id = ? AND id = ?', [$tenantId, $attemptId])
            ?? throw DomainRefused::notFound())->string('certificate_sha256');
        if (! hash_equals($bound, $certificateSha256)) {
            throw DomainRefused::conflict('the signature names another certificate');
        }

        return $this->results->admit(new Actor($tenantId, $userId), $attemptId, $signature);
    }
}
