<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;
use UnexpectedValueException;

/**
 * A validated ValidationReport. `status` is the execution and `decision` the verdict: completed never means valid, and
 * only a completed report has a decision. A report that contradicts itself is refused here, so that no caller can read a
 * "valid" next to a failed or indeterminate dimension. Whether to publish stays a domain decision.
 */
final readonly class ValidationReport
{
    /** @param  list<SignatureReport>  $signatures */
    public function __construct(
        public string $validationId,
        public string $status,
        public string $artifactSha256,
        public ?string $policy,
        public ?string $decision,
        public array $signatures,
        public string $trustBundleVersion,
        public ?string $checkedAt,
    ) {}

    public static function fromValidated(JsonObject $body): self
    {
        $items = $body->get('signatures');
        if (! is_array($items)) {
            throw new UnexpectedValueException('unexpected field type');
        }
        $signatures = [];
        foreach ($items as $item) {
            if (! $item instanceof JsonObject) {
                throw new UnexpectedValueException('unexpected field type');
            }
            $signatures[] = SignatureReport::fromValidated($item);
        }
        $report = new self(
            Fields::string($body, 'validation_id'),
            Fields::string($body, 'status'),
            Fields::string($body, 'artifact_sha256'),
            $body->has('policy') ? Fields::string($body, 'policy') : null,
            $body->get('decision') === null ? null : Fields::string($body, 'decision'),
            $signatures,
            Fields::string($body, 'trust_bundle_version'),
            $body->get('checked_at') === null ? null : Fields::string($body, 'checked_at'),
        );
        if (! $report->coherent()) {
            throw new UnexpectedValueException('the validation report contradicts itself');
        }

        return $report;
    }

    private function coherent(): bool
    {
        if (($this->status === 'completed') !== ($this->decision !== null)) {
            return false;
        }
        if ($this->decision !== 'valid') {
            return true;
        }
        // The Engine leaves only these two unevaluated; anywhere else not_applicable hides a mandatory dimension.
        foreach ($this->signatures as $signature) {
            if ($signature->decision !== 'valid') {
                return false;
            }
            foreach ($signature->checks as $dimension => $check) {
                if ($check['status'] !== 'passed'
                    && ! ($check['status'] === 'not_applicable' && in_array($dimension, ['policy', 'timestamp'], true))) {
                    return false;
                }
            }
        }

        return $this->signatures !== [];
    }
}
