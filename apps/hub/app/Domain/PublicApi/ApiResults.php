<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\Applications\ApplicationAccess;
use App\Domain\Applications\Scope;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\VersionContent;
use App\Domain\DomainRefused;
use App\Domain\Finalization\SignedResults;
use App\Infrastructure\Database\Locks;
use Illuminate\Database\Connection;

/**
 * The outcome of a request, for the application that created it and for no one else (MVP-5). One scope, `artifacts:read`;
 * the request must be the credential's own application's, else "not found", the answer of a request that does not exist.
 * The shapes are those of the published contract and carry nothing the contract does not name: no storage reference,
 * no path, no certificate, no signature, no personal data.
 */
final readonly class ApiResults
{
    private const array DIMENSIONS = ['integrity', 'signature', 'certificate', 'chain', 'revocation', 'policy'];

    private const array OUTCOMES = ['passed', 'failed', 'indeterminate', 'not_checked'];

    public function __construct(
        private Connection $database,
        private ApplicationAccess $access,
        private SigningRequests $requests,
        private SignedResults $results,
        private ApiSignedFiles $files,
    ) {}

    /** @return array<string, mixed> the public SigningResult */
    public function result(ApplicationIdentity $who, string $requestId): array
    {
        return Locks::decision($this->database, function () use ($who, $requestId): array {
            $this->access->require($who, Scope::ArtifactsRead);
            $ref = $this->results->forApplication($who->tenantId, $who->applicationId, $requestId);
            $view = $this->results->view($ref);
            $status = $this->requests->statusOf($who->tenantId, $requestId);

            return [
                'request_id' => $requestId, 'status' => $status, 'environment' => 'sandbox',
                'signed_document' => $status === 'signed' ? $this->files->describe($ref, $view) : null,
                'validation_decision' => $view->validation['decision'] ?? null,
            ];
        });
    }

    /** @return array<string, mixed> the public SigningValidation */
    public function validation(ApplicationIdentity $who, string $requestId): array
    {
        return Locks::decision($this->database, function () use ($who, $requestId): array {
            $this->access->require($who, Scope::ArtifactsRead);
            $view = $this->results->view($this->results->forApplication($who->tenantId, $who->applicationId, $requestId));
            $found = $view->validation;
            $dimensions = [];
            foreach (self::DIMENSIONS as $name) {
                if (isset($found['dimensions'][$name])) {
                    $dimensions[$name] = in_array($found['dimensions'][$name], self::OUTCOMES, true) ? $found['dimensions'][$name] : 'indeterminate';
                }
            }

            return [
                'request_id' => $requestId, 'status' => $this->requests->statusOf($who->tenantId, $requestId), 'environment' => 'sandbox',
                'validation' => $found === null ? null : [
                    'decision' => $found['decision'], 'validated_at' => $found['validatedAt'], 'signature_valid' => $found['signatureValid'],
                    'certificate_bound' => $found['certificateBound'], 'policy_passed' => $found['policyPassed'],
                    // An object even when empty: `[]` would be a list.
                    'dimensions' => (object) $dimensions, 'reason_codes' => $found['reasonCodes'],
                ],
            ];
        });
    }

    /**
     * The signed PDF. A request that is not `signed` has none: 409, never a file. Whatever else is wrong (a held
     * attempt, recovery, a file that no longer matches its record) is 503 and sends no byte.
     */
    public function content(ApplicationIdentity $who, string $requestId): VersionContent
    {
        return Locks::decision($this->database, function () use ($who, $requestId): VersionContent {
            $this->access->require($who, Scope::ArtifactsRead);
            $ref = $this->results->forApplication($who->tenantId, $who->applicationId, $requestId);
            if ($this->requests->statusOf($who->tenantId, $requestId) !== 'signed' || ! $this->results->view($ref)->signedAvailable) {
                throw DomainRefused::conflict('the request has no signed document');
            }

            return $this->results->content($ref);
        });
    }
}
