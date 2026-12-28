<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// The environment gives numbers as text, and config()->integer() refuses text. Anything that is not plain digits is
// left as it is, so that the reader still refuses it.
$seconds = static fn (mixed $value): mixed => is_string($value) && ctype_digit($value) ? (int) $value : $value;

return [
    // production | development | testing | prealpha | staging. No default: missing or unknown is closed.
    'operating_mode' => env('SIGNPORT_OPERATING_MODE'),
    // Staging only (ADR-0026): "issuer,console", exactly the two origins approved for that server.
    'staging_origins' => env('SIGNPORT_STAGING_ORIGINS'),
    'max_body_bytes' => 65536,
    // The signing selection from the signer's page (ADR-0022): off unless set to the literal true, and even then only in
    // development, testing and staging. No holder policy (H-1) is applied: synthetic material only.
    'browser_selection' => env('SIGNPORT_BROWSER_SELECTION') === true,
    // The real Engine finalization under the synthetic laboratory profile (D5-LAB, ADR-0024): off unless set to the
    // literal true, and even then only in development and testing. Otherwise the Engine port stays inert.
    'lab_finalization' => env('SIGNPORT_LAB_FINALIZATION') === true,

    // Installation identity. Authoritative: it must match what signport:installation:init recorded.
    'issuer_origin' => env('SIGNPORT_ISSUER_ORIGIN'),
    'display_name' => env('SIGNPORT_DISPLAY_NAME'),
    'source_code_url' => env('SIGNPORT_SOURCE_CODE_URL'),
    'hub_version' => '0.2.0-dev',

    // Private state outside the database, its backups and the repository: absolute paths on a local file system.
    'keyring_dir' => env('SIGNPORT_AUTHZ_KEYRING_DIR'),
    'keyring_passphrase_file' => env('SIGNPORT_AUTHZ_KEYRING_PASSPHRASE_FILE'),
    'response_sealing_keyring_dir' => env('SIGNPORT_RESPONSE_SEALING_KEYRING_DIR'),
    'idempotency_hmac_keyring_dir' => env('SIGNPORT_IDEMPOTENCY_HMAC_KEYRING_DIR'),
    'recovery_state_dir' => env('SIGNPORT_RECOVERY_STATE_DIR'),

    // Write-once originals shared with the Engine: an absolute directory outside the repository.
    'document_storage_dir' => env('SIGNPORT_DOCUMENT_STORAGE_DIR'),
    'max_document_bytes' => 20 * 1024 * 1024,
    // MVP-5: signed artifacts, in a directory of the Hub alone (never the one the Engine uses), outside the repository;
    // and where the Engine exports its artifacts (default: the shared directory above).
    'signed_storage_dir' => env('SIGNPORT_SIGNED_STORAGE_DIR'),
    'engine_artifact_dir' => env('SIGNPORT_ENGINE_ARTIFACT_DIR'),
    // Uploads of one person (a document or a version), per minute.
    'uploads_per_minute_per_user' => 30,
    // MVP-3: self_hosted or cloud, no default, recorded at initialization: missing, unknown or different from the
    // record refuses every request. Cloud needs a provider;
    // the only one of this build is `development`, with synthetic credits, in development and testing.
    'deployment' => env('SIGNPORT_DEPLOYMENT'),
    'entitlement_provider' => env('SIGNPORT_ENTITLEMENT_PROVIDER'),
    'development_entitlement_credits' => 100,
    // Audit rows older than this may be removed by signport:audit:prune; never below 90.
    'audit_retention_days' => $seconds(env('SIGNPORT_AUDIT_RETENTION_DAYS', 90)),

    // Private Hub-to-Engine channel (plan §16.3). The base URL and the bearer token have no default: missing is closed.
    // https is mandatory; http only in development and testing towards a loopback or private address
    // (EXC-01), and in staging towards a private address (ADR-0026).
    'engine' => [
        'base_url' => env('ENGINE_BASE_URL'),
        'service_token' => env('ENGINE_SERVICE_TOKEN'),
        'ca_bundle' => env('ENGINE_CA_BUNDLE'),
        'client_certificate' => env('ENGINE_CLIENT_CERTIFICATE'),
        'client_key' => env('ENGINE_CLIENT_KEY'),
        // Assumed Engine settings, validated at boot against the reservation timing rules (plan §15.3): they must
        // equal the Engine's ENGINE_OPERATION_DEADLINE_SECONDS and ENGINE_IDEMPOTENCY_RETENTION_SECONDS.
        'operation_deadline_assumed_seconds' => $seconds(env('ENGINE_OPERATION_DEADLINE_ASSUMED_SECONDS', 120)),
        'idempotency_retention_assumed_seconds' => $seconds(env('ENGINE_IDEMPOTENCY_RETENTION_ASSUMED_SECONDS', 86400)),
        // P: the lifetime requested for a preparation (and so for the attempt), at most 900 s.
        'preparation_lifetime_seconds' => $seconds(env('SIGNPORT_PREPARATION_LIFETIME_SECONDS', 600)),
    ],

    // MVP-5 (D1): how long an admitted result may keep being finalized after it was received. At most half of what the
    // Engine keeps of an idempotent operation (idempotency_retention_assumed_seconds), so that a repeat is still recognised.
    'finalization_window_seconds' => $seconds(env('SIGNPORT_FINALIZATION_WINDOW_SECONDS', 3600)),

    // Lifetime of a local authorization, 30 to 300 s; the preparation and the attempt can shorten it (plan §9.3).
    'authorization_ttl_seconds' => $seconds(env('SIGNPORT_AUTHORIZATION_TTL_SECONDS', 120)),
    'issuances_per_minute_per_user' => 30,
    'issuances_per_minute_per_attempt' => 10,
    'login_attempts_per_minute' => 5,
    // Per client /24 (IPv4) or /48 (IPv6).
    'consumptions_per_minute_per_network' => 60,
    'revocations_per_minute_per_user' => 30,
    // A consumption is answered 200 only within this many seconds (1 to 8), below the host's 10 s deadline.
    'consume_response_deadline_seconds' => 8,

    // Addresses of reverse proxies whose X-Forwarded-For is believed, for the client address only.
    'trusted_proxies' => env('SIGNPORT_TRUSTED_PROXIES', ''),
    'public_requests_per_minute' => 120,

    // Web surfaces (ADR-0020, MD-02). The App is the issuer origin. An empty Console origin means the Console is served
    // from the issuer origin under /console (single-domain profile); an empty API origin means the issuer origin.
    'console_origin' => env('SIGNPORT_CONSOLE_ORIGIN'),
    'api_origin' => env('SIGNPORT_API_ORIGIN'),
    // closed (default) | open. Invitations arrive with a later milestone, so 'invite' behaves as closed.
    'registration' => env('SIGNPORT_REGISTRATION', 'closed'),
    // Seconds a verification link and a reset link stay valid.
    'email_verification_ttl_seconds' => 86400,
    'password_reset_ttl_seconds' => 3600,
    'registrations_per_hour_per_network' => 10,
    'account_requests_per_hour_per_address' => 5,
    'outbox_max_attempts' => 6,
    // The public REST API (MVP-3): per credential and per tenant, and failed authentications per client network.
    'public_api_requests_per_minute_per_credential' => 120,
    'public_api_requests_per_minute_per_tenant' => 600,
    'public_api_auth_failures_per_minute_per_network' => 60,
    // What one signed-in person may change in the Console: attempts per window. Revocation has its own bucket.
    'console_mutation_limits' => [
        'activate' => ['attempts' => 10, 'seconds' => 3600],
        'application' => ['attempts' => 30, 'seconds' => 3600],
        'credential' => ['attempts' => 30, 'seconds' => 3600],
        'revoke' => ['attempts' => 120, 'seconds' => 3600],
        'edit' => ['attempts' => 120, 'seconds' => 3600],
    ],
    // Shown to every user of an installation that is not in production.
    'development_notice' => env('SIGNPORT_DEVELOPMENT_NOTICE', true),
];
