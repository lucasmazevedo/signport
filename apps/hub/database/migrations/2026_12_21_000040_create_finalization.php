<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-5: finalization, publication and the end of a request (ADR-0020, Prompt 44.2).
//
// An admitted result is the work item of a durable finalization (completion by the Engine, a private copy of the
// artifact, a validation report). The database, not the worker, refuses a publication whose conditions are absent:
// `signing -> signed` needs a published artifact whose latest validation is `valid`, bound to this attempt's
// certificate and policy, on a request that is still open, an attempt without hold, and the current epoch and
// generation. Usage is captured only for a closed request with a signed attempt, and released only by the database.
//
// Additive over the merged migrations. The merged triggers are replaced by CREATE OR REPLACE with the same bodies plus
// the new edges; nothing merged is edited.
return new class extends Migration
{
    public function up(): void
    {
        $this->results();
        $this->tables();
        $this->attempts();
        $this->requests();
        $this->usage();
        $this->audit();
    }

    public function down(): void
    {
        throw new LogicException('finalization records are not reversible');
    }

    /** The raw signature is kept sealed and is wiped once the artifact is recorded; the plaintext column goes away. */
    private function results(): void
    {
        DB::unprepared(<<<'SQL'
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.signing_results) THEN
                    RAISE EXCEPTION 'received signatures are stored in plaintext in this database: discard them before upgrading'
                        USING ERRCODE = 'restrict_violation';
                END IF;
            END $$;
            DROP TRIGGER signing_results_keep ON signing_results;
            ALTER TABLE signing_results DROP COLUMN signature;
            ALTER TABLE signing_results ADD COLUMN signature_enc text
                CHECK (signature_enc IS NULL OR octet_length(signature_enc) BETWEEN 256 AND 4096);
            ALTER TABLE signing_results ADD COLUMN wiped_at timestamptz;
            ALTER TABLE signing_results ADD CONSTRAINT signing_results_sealed CHECK ((signature_enc IS NULL) = (wiped_at IS NOT NULL));
            -- A new row is sealed. The only change a row ever sees is the wipe, once the artifact is recorded.
            CREATE OR REPLACE FUNCTION signing_results_wipe() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'DELETE is refused on signing_results' USING ERRCODE = 'restrict_violation';
                END IF;
                IF to_jsonb(NEW) - 'signature_enc' - 'wiped_at' IS DISTINCT FROM to_jsonb(OLD) - 'signature_enc' - 'wiped_at'
                    OR OLD.signature_enc IS NULL OR NEW.signature_enc IS NOT NULL THEN
                    RAISE EXCEPTION 'a received signature is only ever wiped' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM public.signing_finalizations f
                    WHERE f.tenant_id = OLD.tenant_id AND f.attempt_id = OLD.attempt_id AND f.artifact_sha256 IS NOT NULL) THEN
                    RAISE EXCEPTION 'a received signature is wiped after its artifact is recorded' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signing_results_wipe BEFORE UPDATE OR DELETE ON signing_results
                FOR EACH ROW EXECUTE FUNCTION signing_results_wipe();
            ALTER TABLE signing_results ADD CONSTRAINT signing_results_tenant_attempt UNIQUE (tenant_id, attempt_id);
            SQL);
    }

    private function tables(): void
    {
        DB::unprepared(<<<'SQL'
            -- One finalization per admitted result. The deadline is its own, immutable, and never extends the admission
            -- of a result: admission still needs the attempt's deadline (D1).
            CREATE TABLE signing_finalizations (
                attempt_id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                signing_request_id uuid NOT NULL,
                document_version_id uuid NOT NULL,
                restore_epoch integer NOT NULL,
                state text NOT NULL DEFAULT 'admitted' CHECK (state IN ('admitted', 'completed', 'validating', 'published', 'failed', 'held')),
                finalization_deadline timestamptz NOT NULL,
                -- Stable for the life of the operation: the Engine recognises a repeat of the same signature.
                complete_key text NOT NULL CHECK (complete_key = 'fin-' || replace(attempt_id::text, '-', '')),
                artifact_ref text CHECK (artifact_ref ~ '^artifacts/[0-9a-f-]{36}/[0-9a-f]{64}\.bin$'),
                artifact_sha256 char(64) CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
                artifact_size bigint CHECK (artifact_size > 0),
                completed_at timestamptz,
                validation_round integer NOT NULL DEFAULT 0 CHECK (validation_round BETWEEN 0 AND 20),
                validation_key text CHECK (validation_key ~ '^val-[0-9a-f]{32}-[0-9]{1,2}$'),
                validation_id text CHECK (validation_id ~ '^[A-Za-z0-9_-]{1,64}$'),
                attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                next_run_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                lease_token uuid,
                lease_until timestamptz,
                failure_code text CHECK (failure_code ~ '^[a-z_]{1,64}$'),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (tenant_id, attempt_id),
                FOREIGN KEY (tenant_id, attempt_id, signing_request_id, document_version_id)
                    REFERENCES signing_attempts (tenant_id, id, signing_request_id, document_version_id),
                FOREIGN KEY (tenant_id, attempt_id, restore_epoch) REFERENCES signing_attempts (tenant_id, id, restore_epoch),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES signing_results (tenant_id, attempt_id),
                CHECK ((artifact_ref IS NULL) = (artifact_sha256 IS NULL) AND (artifact_sha256 IS NULL) = (artifact_size IS NULL)
                    AND (artifact_sha256 IS NULL) = (completed_at IS NULL)),
                CHECK (state NOT IN ('completed', 'validating', 'published') OR artifact_sha256 IS NOT NULL),
                CHECK ((state IN ('failed', 'held')) = (failure_code IS NOT NULL)),
                CHECK ((lease_token IS NULL) = (lease_until IS NULL))
            );
            CREATE INDEX signing_finalizations_due ON signing_finalizations (next_run_at)
                WHERE state IN ('admitted', 'completed', 'validating');

            CREATE OR REPLACE FUNCTION signing_finalizations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                received timestamptz;
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    SELECT received_at INTO received FROM public.signing_results WHERE tenant_id = NEW.tenant_id AND attempt_id = NEW.attempt_id;
                    IF received IS NULL OR NEW.state <> 'admitted' OR NEW.validation_round <> 0 OR NEW.artifact_sha256 IS NOT NULL THEN
                        RAISE EXCEPTION 'a finalization starts from a received result' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.signing_attempts a WHERE a.id = NEW.attempt_id AND a.status = 'signing' AND NOT a.integrity_hold) THEN
                        RAISE EXCEPTION 'a finalization belongs to a signing attempt' USING ERRCODE = 'check_violation';
                    END IF;
                    -- Within what the Engine retains (idempotency record, 24 h by default) and after the result.
                    IF NEW.finalization_deadline <= clock_timestamp() OR NEW.finalization_deadline > received + interval '24 hours' THEN
                        RAISE EXCEPTION 'the finalization deadline is out of bounds' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF OLD.state IN ('published', 'failed', 'held') THEN
                    RAISE EXCEPTION 'a settled finalization never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.state <> OLD.state AND (OLD.state, NEW.state) NOT IN (
                    ('admitted', 'completed'), ('completed', 'validating'), ('validating', 'published'),
                    ('admitted', 'failed'), ('completed', 'failed'), ('validating', 'failed'),
                    ('admitted', 'held'), ('completed', 'held'), ('validating', 'held')) THEN
                    RAISE EXCEPTION 'forbidden finalization transition % to %', OLD.state, NEW.state USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.validation_round < OLD.validation_round OR NEW.validation_round > OLD.validation_round + 1 OR NEW.attempts < OLD.attempts THEN
                    RAISE EXCEPTION 'a round and a counter only increase' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.state = 'published' AND NOT EXISTS (SELECT 1 FROM public.signed_artifacts s
                    WHERE s.tenant_id = NEW.tenant_id AND s.attempt_id = NEW.attempt_id AND s.published_at IS NOT NULL) THEN
                    RAISE EXCEPTION 'published without a published artifact' USING ERRCODE = 'restrict_violation';
                END IF;
                NEW.updated_at := clock_timestamp();
                RETURN NEW;
            END $$;
            CREATE TRIGGER signing_finalizations_guard BEFORE INSERT OR UPDATE ON signing_finalizations
                FOR EACH ROW EXECUTE FUNCTION signing_finalizations_guard();
            CREATE TRIGGER signing_finalizations_immutable BEFORE UPDATE ON signing_finalizations
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('attempt_id', 'tenant_id', 'signing_request_id',
                    'document_version_id', 'restore_epoch', 'finalization_deadline', 'complete_key', 'created_at');
            CREATE TRIGGER signing_finalizations_set_once BEFORE UPDATE ON signing_finalizations
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('artifact_ref', 'artifact_sha256', 'artifact_size', 'completed_at', 'failure_code');
            CREATE TRIGGER signing_finalizations_keep BEFORE DELETE ON signing_finalizations
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER signing_finalizations_no_truncate BEFORE TRUNCATE ON signing_finalizations
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- What the Engine said about one validation of the stored artifact. The decision is recorded as observed;
            -- the dimensions are what publication reads, never the echoed request.
            CREATE TABLE validation_reports (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                attempt_id uuid NOT NULL,
                round integer NOT NULL CHECK (round BETWEEN 1 AND 20),
                validation_id text NOT NULL CHECK (validation_id ~ '^[A-Za-z0-9_-]{1,64}$'),
                artifact_sha256 char(64) NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
                expected_policy text NOT NULL CHECK (expected_policy IN ('icpbr-pades-rb')),
                expected_certificate_sha256 char(64) NOT NULL CHECK (expected_certificate_sha256 ~ '^[0-9a-f]{64}$'),
                execution_status text NOT NULL CHECK (execution_status IN ('completed', 'failed')),
                decision text CHECK (decision IN ('valid', 'invalid', 'indeterminate')),
                signature_valid boolean NOT NULL,
                certificate_bound boolean NOT NULL,
                policy_passed boolean NOT NULL,
                dimensions jsonb NOT NULL CHECK (jsonb_typeof(dimensions) = 'object' AND octet_length(dimensions::text) <= 2048),
                reason_codes text[] NOT NULL DEFAULT '{}' CHECK (cardinality(reason_codes) <= 16),
                validated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (tenant_id, attempt_id, round),
                UNIQUE (tenant_id, attempt_id, id),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES signing_finalizations (tenant_id, attempt_id),
                CHECK ((execution_status = 'completed') = (decision IS NOT NULL)),
                CHECK (decision IS DISTINCT FROM 'valid' OR (signature_valid AND certificate_bound AND policy_passed))
            );
            CREATE TRIGGER validation_reports_keep BEFORE UPDATE OR DELETE ON validation_reports
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER validation_reports_no_truncate BEFORE TRUNCATE ON validation_reports
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- The signed artifact: a derived object, never the original. `published_at` is the single moment it becomes
            -- visible to a reader, and the database decides whether it may.
            CREATE TABLE signed_artifacts (
                attempt_id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                signing_request_id uuid NOT NULL,
                document_version_id uuid NOT NULL,
                preparation_id uuid NOT NULL,
                storage_ref text NOT NULL UNIQUE CHECK (storage_ref = 'signed/' || tenant_id || '/' || attempt_id || '.pdf'),
                sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
                size_bytes bigint NOT NULL CHECK (size_bytes > 0),
                copied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                validation_report_id uuid,
                published_at timestamptz,
                UNIQUE (tenant_id, attempt_id),
                FOREIGN KEY (tenant_id, attempt_id, signing_request_id, document_version_id)
                    REFERENCES signing_attempts (tenant_id, id, signing_request_id, document_version_id),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES signing_finalizations (tenant_id, attempt_id),
                FOREIGN KEY (tenant_id, attempt_id, validation_report_id) REFERENCES validation_reports (tenant_id, attempt_id, id),
                CHECK ((validation_report_id IS NULL) = (published_at IS NULL))
            );

            CREATE OR REPLACE FUNCTION signed_artifacts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                bound record;
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.published_at IS NOT NULL THEN
                        RAISE EXCEPTION 'an artifact is recorded before it is published' USING ERRCODE = 'check_violation';
                    END IF;
                    -- The recorded copy is the one the Engine completed, to the byte.
                    IF NOT EXISTS (SELECT 1 FROM public.signing_finalizations f
                        WHERE f.tenant_id = NEW.tenant_id AND f.attempt_id = NEW.attempt_id AND f.artifact_sha256 = NEW.sha256
                            AND f.artifact_size = NEW.size_bytes AND f.state IN ('completed', 'validating')) THEN
                        RAISE EXCEPTION 'the artifact is not the completed one' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.engine_preparations p
                        WHERE p.tenant_id = NEW.tenant_id AND p.attempt_id = NEW.attempt_id AND p.preparation_id = NEW.preparation_id) THEN
                        RAISE EXCEPTION 'the artifact names another preparation' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF OLD.published_at IS NOT NULL THEN
                    RAISE EXCEPTION 'a published artifact never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                IF to_jsonb(NEW) - 'validation_report_id' - 'published_at' IS DISTINCT FROM to_jsonb(OLD) - 'validation_report_id' - 'published_at' THEN
                    RAISE EXCEPTION 'a recorded artifact only gets published' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.published_at IS NULL THEN
                    RETURN NEW;
                END IF;
                -- Publication: every condition, read from the rows, not from what a caller says.
                SELECT a.status, a.integrity_hold, a.restore_epoch, a.integrity_generation, a.certificate_sha256,
                       r.status AS request_status, r.policy, i.restore_epoch AS current_epoch, i.integrity_generation AS current_generation
                    INTO bound
                    FROM public.signing_attempts a
                    JOIN public.signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id
                    CROSS JOIN public.installation i
                    WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.attempt_id;
                IF bound.status IS DISTINCT FROM 'signing' OR bound.integrity_hold OR bound.request_status <> 'open'
                    OR bound.restore_epoch <> bound.current_epoch OR bound.integrity_generation <> bound.current_generation THEN
                    RAISE EXCEPTION 'this attempt is not eligible for publication' USING ERRCODE = 'restrict_violation';
                END IF;
                IF EXISTS (SELECT 1 FROM public.engine_integrity_incidents WHERE status <> 'cleared'
                    AND (scope = 'global' OR attempt_id = NEW.attempt_id)) THEN
                    RAISE EXCEPTION 'an incident is not cleared' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM public.validation_reports v
                    WHERE v.tenant_id = NEW.tenant_id AND v.attempt_id = NEW.attempt_id AND v.id = NEW.validation_report_id
                        AND v.decision = 'valid' AND v.execution_status = 'completed'
                        AND v.signature_valid AND v.certificate_bound AND v.policy_passed
                        AND v.artifact_sha256 = NEW.sha256 AND v.expected_policy = bound.policy
                        AND v.expected_certificate_sha256 = bound.certificate_sha256
                        AND v.round = (SELECT max(round) FROM public.validation_reports w WHERE w.tenant_id = NEW.tenant_id AND w.attempt_id = NEW.attempt_id)) THEN
                    RAISE EXCEPTION 'publication needs the latest valid report of this artifact, its certificate and its policy' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM public.signing_finalizations f WHERE f.tenant_id = NEW.tenant_id AND f.attempt_id = NEW.attempt_id
                    AND f.state = 'validating' AND f.artifact_sha256 = NEW.sha256) THEN
                    RAISE EXCEPTION 'publication follows the validation of the recorded artifact' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signed_artifacts_guard BEFORE INSERT OR UPDATE ON signed_artifacts
                FOR EACH ROW EXECUTE FUNCTION signed_artifacts_guard();
            CREATE TRIGGER signed_artifacts_keep BEFORE DELETE ON signed_artifacts
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER signed_artifacts_no_truncate BEFORE TRUNCATE ON signed_artifacts
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    /** `signed` is terminal; `signing -> signed` and `signing -> failed` are new edges of the P1.5 graph (D1). */
    private function attempts(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE signing_attempts DROP CONSTRAINT signing_attempts_status_check;
            ALTER TABLE signing_attempts ADD CONSTRAINT signing_attempts_status_check CHECK (status IN ('preparing',
                'awaiting_consent', 'awaiting_signature', 'signing', 'reconciliation_required', 'failed', 'cancelled', 'expired', 'signed'));

            CREATE OR REPLACE FUNCTION signing_attempts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'preparing' OR NEW.integrity_hold OR NEW.state_version <> 0 THEN
                        RAISE EXCEPTION 'a signing attempt starts preparing' USING ERRCODE = 'check_violation';
                    END IF;
                    IF (SELECT status FROM public.signing_requests WHERE id = NEW.signing_request_id FOR SHARE)
                        IS DISTINCT FROM 'open' THEN
                        RAISE EXCEPTION 'an attempt belongs to an open request' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.installation
                        WHERE restore_epoch = NEW.restore_epoch AND integrity_generation = NEW.integrity_generation) THEN
                        RAISE EXCEPTION 'an attempt is bound to the current installation epoch and generation'
                            USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                -- Terminal rows never change and never come back (§10).
                IF OLD.status IN ('failed', 'cancelled', 'expired', 'signed') THEN
                    RAISE EXCEPTION 'a terminal attempt never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                IF OLD.integrity_hold AND NOT NEW.integrity_hold THEN
                    RAISE EXCEPTION 'an integrity hold is never lifted' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.certificate_sha256 IS DISTINCT FROM OLD.certificate_sha256 AND EXISTS (SELECT 1
                    FROM public.engine_preparations WHERE attempt_id = NEW.id AND certificate_sha256 <> NEW.certificate_sha256) THEN
                    RAISE EXCEPTION 'the preparation names another certificate' USING ERRCODE = 'check_violation';
                END IF;
                IF NEW.integrity_hold AND NEW.status <> OLD.status AND NEW.status IN ('awaiting_signature', 'signing', 'signed') THEN
                    RAISE EXCEPTION 'a held attempt does not advance' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.status = OLD.status THEN
                    IF NEW.state_version < OLD.state_version THEN
                        RAISE EXCEPTION 'state_version only increases' USING ERRCODE = 'restrict_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF (OLD.status, NEW.status) NOT IN (
                    ('preparing', 'awaiting_consent'), ('preparing', 'failed'), ('preparing', 'expired'),
                    ('preparing', 'reconciliation_required'), ('preparing', 'cancelled'),
                    ('awaiting_consent', 'awaiting_signature'), ('awaiting_consent', 'reconciliation_required'),
                    ('awaiting_consent', 'cancelled'), ('awaiting_consent', 'expired'),
                    ('awaiting_signature', 'cancelled'), ('awaiting_signature', 'signing'),
                    ('awaiting_signature', 'reconciliation_required'), ('awaiting_signature', 'expired'),
                    ('signing', 'reconciliation_required'), ('signing', 'cancelled'), ('signing', 'expired'),
                    ('signing', 'failed'), ('signing', 'signed'),
                    ('reconciliation_required', 'failed'), ('reconciliation_required', 'cancelled')
                ) THEN
                    RAISE EXCEPTION 'forbidden signing attempt transition % to %', OLD.status, NEW.status
                        USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.state_version <> OLD.state_version + 1 THEN
                    RAISE EXCEPTION 'a transition advances state_version by one' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.status = 'signed' AND NOT EXISTS (SELECT 1 FROM public.signed_artifacts s
                    WHERE s.tenant_id = OLD.tenant_id AND s.attempt_id = OLD.id AND s.published_at IS NOT NULL) THEN
                    RAISE EXCEPTION 'an attempt is signed by a published artifact' USING ERRCODE = 'restrict_violation';
                END IF;
                IF OLD.status = 'signing' AND NEW.status = 'failed' AND NEW.failure_code IS NULL THEN
                    RAISE EXCEPTION 'a failed attempt says why' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            SQL);
    }

    /** `expired` ends a request whose deadline passed with nothing in flight (D2); the database releases its use. */
    private function requests(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE signing_requests DROP CONSTRAINT signing_requests_status_check;
            ALTER TABLE signing_requests ADD CONSTRAINT signing_requests_status_check
                CHECK (status IN ('awaiting_signer', 'open', 'cancelled', 'closed', 'expired'));

            CREATE OR REPLACE FUNCTION signing_requests_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NOT ((NEW.status = 'open' AND NEW.signer_membership_id IS NOT NULL)
                        OR (NEW.status = 'awaiting_signer' AND NEW.signer_membership_id IS NULL)) THEN
                        RAISE EXCEPTION 'a signing request starts open or awaiting its signer' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.document_versions
                        WHERE id = NEW.document_version_id AND immutable_at IS NOT NULL) THEN
                        RAISE EXCEPTION 'only an immutable document version is signed' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF NOT ((OLD.status = 'open' AND NEW.status IN ('open', 'cancelled', 'closed', 'expired'))
                    OR (OLD.status = 'awaiting_signer' AND NEW.status IN ('awaiting_signer', 'open', 'cancelled', 'expired'))) THEN
                    RAISE EXCEPTION 'forbidden signing request transition % to %', OLD.status, NEW.status
                        USING ERRCODE = 'restrict_violation';
                END IF;
                IF OLD.status = 'awaiting_signer' AND NEW.status = 'open' THEN
                    IF NOT EXISTS (SELECT 1 FROM public.application_signing_requests
                        WHERE request_id = NEW.id AND expires_at > clock_timestamp()) THEN
                        RAISE EXCEPTION 'an expired invitation is not claimed' USING ERRCODE = 'restrict_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.signing_invitations
                        WHERE request_id = NEW.id AND claimed_at IS NOT NULL AND revoked_at IS NULL) THEN
                        RAISE EXCEPTION 'a request is opened only by a claimed invitation' USING ERRCODE = 'restrict_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.application_signing_requests a
                        JOIN public.tenants t ON t.id = a.tenant_id
                        JOIN public.document_versions v ON v.tenant_id = a.tenant_id AND v.id = NEW.document_version_id
                        JOIN public.documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id
                        WHERE a.request_id = NEW.id AND t.status = 'active' AND d.archived_at IS NULL
                            AND (a.application_id IS NULL OR EXISTS (SELECT 1 FROM public.applications p
                                WHERE p.tenant_id = a.tenant_id AND p.id = a.application_id AND p.status = 'active'))
                        FOR SHARE OF d) THEN
                        RAISE EXCEPTION 'this invitation can no longer be claimed' USING ERRCODE = 'restrict_violation';
                    END IF;
                END IF;
                IF OLD.status = 'awaiting_signer' AND NEW.status <> 'open' AND NEW.signer_membership_id IS NOT NULL THEN
                    RAISE EXCEPTION 'a signer is bound only by opening the request' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.status = 'expired' THEN
                    -- Only a request with a deadline, past it, and nothing in flight: an unresolved operation keeps its use.
                    IF NOT EXISTS (SELECT 1 FROM public.application_signing_requests
                        WHERE request_id = NEW.id AND expires_at <= clock_timestamp()) THEN
                        RAISE EXCEPTION 'a request expires at its deadline' USING ERRCODE = 'restrict_violation';
                    END IF;
                    IF EXISTS (SELECT 1 FROM public.signing_attempts s WHERE s.signing_request_id = NEW.id
                        AND s.status NOT IN ('failed', 'cancelled', 'expired')) THEN
                        RAISE EXCEPTION 'a request with an attempt that has not ended does not expire' USING ERRCODE = 'restrict_violation';
                    END IF;
                END IF;
                IF NEW.status = 'closed' AND NOT EXISTS (SELECT 1 FROM public.signing_attempts s
                    WHERE s.tenant_id = NEW.tenant_id AND s.signing_request_id = NEW.id AND s.status = 'signed') THEN
                    RAISE EXCEPTION 'a request is closed by a signed attempt' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;

            CREATE OR REPLACE FUNCTION signing_requests_expired() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                UPDATE public.signing_usage SET state = 'released', settled_at = clock_timestamp()
                    WHERE request_id = NEW.id AND state = 'reserved';
                UPDATE public.signing_invitations SET revoked_at = clock_timestamp()
                    WHERE request_id = NEW.id AND revoked_at IS NULL AND claimed_at IS NULL;
                RETURN NULL;
            END $$;
            CREATE TRIGGER signing_requests_expired AFTER UPDATE OF status ON signing_requests
                FOR EACH ROW WHEN (NEW.status = 'expired' AND OLD.status <> 'expired')
                EXECUTE FUNCTION signing_requests_expired();
            SQL);
    }

    /** One settlement: `reserved -> captured` by a signed request, `reserved -> released` by the database. */
    private function usage(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE OR REPLACE FUNCTION signing_usage_settle() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.state IS DISTINCT FROM OLD.state THEN
                    IF OLD.state <> 'reserved' OR NEW.state NOT IN ('captured', 'released') THEN
                        RAISE EXCEPTION 'usage settles once, from reserved' USING ERRCODE = 'restrict_violation';
                    END IF;
                    IF NEW.state = 'captured' AND NOT EXISTS (SELECT 1 FROM public.signing_requests r
                        JOIN public.signing_attempts a ON a.tenant_id = r.tenant_id AND a.signing_request_id = r.id
                        WHERE r.tenant_id = OLD.tenant_id AND r.id = OLD.request_id AND r.status = 'closed' AND a.status = 'signed') THEN
                        RAISE EXCEPTION 'usage is captured by a signed request' USING ERRCODE = 'restrict_violation';
                    END IF;
                    IF NEW.state = 'released' AND NOT EXISTS (SELECT 1 FROM public.signing_requests r
                        WHERE r.tenant_id = OLD.tenant_id AND r.id = OLD.request_id AND r.status IN ('cancelled', 'expired')) THEN
                        RAISE EXCEPTION 'usage is released by a cancelled or expired request' USING ERRCODE = 'restrict_violation';
                    END IF;
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signing_usage_settle BEFORE UPDATE ON signing_usage
                FOR EACH ROW EXECUTE FUNCTION signing_usage_settle();
            SQL);
    }

    /** The catalogue of 000008, plus what finalization writes. Detail names stay within the recorder's allow-list. */
    private function audit(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE audit_events DROP CONSTRAINT audit_events_event_type_check;
            ALTER TABLE audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (event_type IN (
                'installation.provisioned', 'installation.config_mismatch', 'installation.prealpha_risk_accepted',
                'installation.mode_refused',
                'hub.restore_recovery_started', 'hub.restore_recovery_step_completed', 'hub.restore_recovery_finished',
                'hub.restore_recovery_reopened',
                'key.generated', 'key.activated', 'key.rotated', 'key.revoked', 'key.retired', 'key.quarantined',
                'key.startup_check_failed',
                'authorization.issued', 'authorization.issue_refused', 'authorization.superseded', 'authorization.revoked',
                'authorization.expired', 'authorization.consumed', 'authorization.consume_refused',
                'authorization.consume_outcome_unknown',
                'attempt.cancelled', 'attempt.failed', 'attempt.expired', 'attempt.reconciliation_required', 'attempt.reconciled',
                'engine.integrity_incident', 'engine.incident_evidence_added', 'engine.incident_acknowledged',
                'engine.incident_investigating', 'engine.incident_resolved', 'engine.incident_cleared', 'engine.dispatch_unknown',
                'consent.recorded', 'consent.withdrawn',
                'audit.retention_run',
                'secret.rotated', 'secret.destroyed', 'secret.compromise_purged', 'secret.open_failed',
                'authority.suspended', 'document.version_added', 'signing_request.created', 'authorization.integrity_failed',
                'account.registered', 'account.email_verified', 'account.login_succeeded', 'account.login_refused',
                'account.logout', 'account.sessions_revoked', 'account.password_reset_requested', 'account.password_reset',
                'account.password_changed', 'account.profile_updated', 'account.created_by_operator',
                'workspace.provisioned', 'workspace.developer_access_changed',
                'document.created', 'document.archived', 'document.downloaded',
                'application.created', 'application.updated', 'application.disabled', 'credential.created',
                'credential.rotated', 'credential.revoked', 'credential.refused', 'signing_request.cancelled',
                'signing_request.signer_claimed', 'signing_request.link_issued',
                'signature.result_received', 'signature.result_refused', 'signature.published', 'signature.failed',
                'webhook.endpoint_created', 'webhook.endpoint_disabled', 'webhook.delivered', 'webhook.delivery_failed',
                'outbox.event_failed',
                -- MVP-5: finalization.
                'signature.completed', 'signature.completion_refused', 'signature.validated', 'signature.held',
                'signature.downloaded', 'signing_request.expired'));
            SQL);
    }
};
