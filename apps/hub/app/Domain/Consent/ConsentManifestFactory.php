<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Consent;

use App\Domain\DomainRefused;
use App\Domain\Installation\Installation;
use App\Domain\Signatures\Purpose;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Database\Row;

/** Builds the manifest from persisted rows only. A caller never supplies or alters any of its text. */
final readonly class ConsentManifestFactory
{
    public function __construct(private SchemaValidator $schemas) {}

    /** @param Row $row purpose_code, display_name, display_label, version_number, sha256, certificate_label, certificate_sha256 */
    public function build(Installation $installation, Row $row): ConsentManifest
    {
        $label = $row->nullableString('certificate_label');
        $fingerprint = $row->nullableString('certificate_sha256');
        $purpose = Purpose::tryFrom($row->string('purpose_code'));
        if ($label === null || $fingerprint === null || $purpose === null) {
            throw DomainRefused::conflict('the signing context is incomplete');
        }
        $manifest = JsonObject::fromMap([
            'manifest_version' => 1,
            'instance' => JsonObject::fromMap([
                'instance_id' => $installation->instanceId,
                'name' => $installation->displayName,
                'origin' => $installation->issuerOrigin,
            ]),
            'purpose' => $purpose->label(),
            'signer' => JsonObject::fromMap(['display_name' => $row->string('display_name')]),
            'document' => JsonObject::fromMap([
                'title' => $row->string('display_label'),
                'version_number' => $row->int('version_number'),
                'document_sha256' => $row->string('sha256'),
            ]),
            'certificate' => JsonObject::fromMap(['subject' => $label, 'certificate_sha256' => $fingerprint]),
            'item_count' => 1,
        ]);
        if (! $this->schemas->accepts('authorization/consent-manifest.schema.json', $manifest)) {
            throw DomainRefused::conflict('the consent manifest is not valid');
        }
        $canonical = Jcs::canonicalize($manifest);

        return new ConsentManifest($canonical, hash('sha256', $canonical));
    }
}
