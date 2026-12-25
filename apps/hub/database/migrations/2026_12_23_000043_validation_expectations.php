<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-5: what a validation round expects is stored with its key before the Engine is asked, and never changes. A report
// is recorded only for a stored request with the same expectations and digest; a decided one names its trust bundle.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE validation_requests (
                tenant_id uuid NOT NULL,
                attempt_id uuid NOT NULL,
                round integer NOT NULL CHECK (round BETWEEN 1 AND 20),
                validation_key text NOT NULL UNIQUE CHECK (validation_key ~ '^val-[0-9a-f]{32}-[0-9]{1,2}$'),
                artifact_sha256 char(64) NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
                expected_policy text NOT NULL CHECK (expected_policy IN ('icpbr-pades-rb')),
                expected_certificate_sha256 char(64) NOT NULL CHECK (expected_certificate_sha256 ~ '^[0-9a-f]{64}$'),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                PRIMARY KEY (tenant_id, attempt_id, round),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES signing_finalizations (tenant_id, attempt_id)
            );

            CREATE OR REPLACE FUNCTION validation_requests_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM public.signing_finalizations f
                    JOIN public.signing_attempts a ON a.tenant_id = f.tenant_id AND a.id = f.attempt_id
                    JOIN public.signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id
                    WHERE f.tenant_id = NEW.tenant_id AND f.attempt_id = NEW.attempt_id AND f.state = 'validating'
                        AND f.validation_round = NEW.round AND f.validation_key = NEW.validation_key
                        AND f.artifact_sha256 = NEW.artifact_sha256 AND r.policy = NEW.expected_policy
                        AND a.certificate_sha256 = NEW.expected_certificate_sha256) THEN
                    RAISE EXCEPTION 'a validation request expects what the attempt was bound to' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER validation_requests_guard BEFORE INSERT ON validation_requests
                FOR EACH ROW EXECUTE FUNCTION validation_requests_guard();
            CREATE TRIGGER validation_requests_keep BEFORE UPDATE OR DELETE ON validation_requests
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER validation_requests_no_truncate BEFORE TRUNCATE ON validation_requests
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- Nullable for rows recorded before this migration; publication refuses those.
            ALTER TABLE validation_reports ADD COLUMN trust_bundle_version text
                CHECK (octet_length(trust_bundle_version) BETWEEN 1 AND 256);

            CREATE OR REPLACE FUNCTION validation_reports_bound() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM public.validation_requests q
                    WHERE q.tenant_id = NEW.tenant_id AND q.attempt_id = NEW.attempt_id AND q.round = NEW.round
                        AND q.artifact_sha256 = NEW.artifact_sha256 AND q.expected_policy = NEW.expected_policy
                        AND q.expected_certificate_sha256 = NEW.expected_certificate_sha256) THEN
                    RAISE EXCEPTION 'a report answers a stored validation request' USING ERRCODE = 'check_violation';
                END IF;
                IF NEW.decision IS NOT NULL AND NEW.trust_bundle_version IS NULL THEN
                    RAISE EXCEPTION 'a decided report names its trust bundle' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER validation_reports_bound BEFORE INSERT ON validation_reports
                FOR EACH ROW EXECUTE FUNCTION validation_reports_bound();
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('validation records are not reversible');
    }
};
