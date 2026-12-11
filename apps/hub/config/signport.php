<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

return [
    // production | development | testing | prealpha. No default: missing or unknown is closed.
    'operating_mode' => env('SIGNPORT_OPERATING_MODE'),
    'max_body_bytes' => 65536,

    // Installation identity. Authoritative: it must match what signport:installation:init recorded.
    'issuer_origin' => env('SIGNPORT_ISSUER_ORIGIN'),
    'display_name' => env('SIGNPORT_DISPLAY_NAME'),
    'source_code_url' => env('SIGNPORT_SOURCE_CODE_URL'),
    'hub_version' => '0.2.0-dev',

    // Private state outside the database, its backups and the repository: absolute paths on a local file system.
    'keyring_dir' => env('SIGNPORT_AUTHZ_KEYRING_DIR'),
    'keyring_passphrase_file' => env('SIGNPORT_AUTHZ_KEYRING_PASSPHRASE_FILE'),
    'recovery_state_dir' => env('SIGNPORT_RECOVERY_STATE_DIR'),

    // Write-once originals shared with the Engine: an absolute directory outside the repository.
    'document_storage_dir' => env('SIGNPORT_DOCUMENT_STORAGE_DIR'),
    'max_document_bytes' => 20 * 1024 * 1024,
    // Audit rows older than this may be removed by signport:audit:prune; never below 90.
    'audit_retention_days' => env('SIGNPORT_AUDIT_RETENTION_DAYS', 90),

    // Addresses of reverse proxies whose X-Forwarded-For is believed, for the client address only.
    'trusted_proxies' => env('SIGNPORT_TRUSTED_PROXIES', ''),
    'public_requests_per_minute' => 120,
];
