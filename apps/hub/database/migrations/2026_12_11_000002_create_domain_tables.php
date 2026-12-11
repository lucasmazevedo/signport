<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// Identity, tenancy, documents, signing, consent and audit (plan §8, §10, §18.2), plus the schemas of the
// authorization, idempotency, Engine dispatch, observation and incident tables. Nothing here issues, consumes or
// dispatches: the constraints and triggers refuse what no later action may ever do.
//
// A copied identifier or value is always part of a composite foreign key to the row it was copied from (§8.1), so
// two rows cannot disagree even within one tenant.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared('CREATE EXTENSION IF NOT EXISTS citext');
        $this->guards();
        $this->identity();
        $this->documents();
        $this->signing();
        $this->engine();
        $this->consent();
        $this->authorization();
        $this->audit();
    }

    /** Evidence and decision records are not a reversible migration: discard the whole database instead. */
    public function down(): void
    {
        throw new LogicException('the domain tables are not reversible');
    }

    /** Trigger functions shared by several tables. */
    private function guards(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE OR REPLACE FUNCTION signport_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION '% is refused on %', TG_OP, TG_TABLE_NAME USING ERRCODE = 'restrict_violation';
            END $$;

            -- Trigger arguments name the columns of this row that never change.
            CREATE OR REPLACE FUNCTION signport_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                column_name text;
            BEGIN
                FOREACH column_name IN ARRAY TG_ARGV LOOP
                    IF (to_jsonb(OLD) -> column_name) IS DISTINCT FROM (to_jsonb(NEW) -> column_name) THEN
                        RAISE EXCEPTION '%.% is immutable', TG_TABLE_NAME, column_name USING ERRCODE = 'restrict_violation';
                    END IF;
                END LOOP;
                RETURN NEW;
            END $$;

            -- Trigger arguments name the columns that are set once and then never change.
            CREATE OR REPLACE FUNCTION signport_set_once() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                column_name text;
            BEGIN
                FOREACH column_name IN ARRAY TG_ARGV LOOP
                    IF (to_jsonb(OLD) ->> column_name) IS NOT NULL
                        AND (to_jsonb(OLD) -> column_name) IS DISTINCT FROM (to_jsonb(NEW) -> column_name) THEN
                        RAISE EXCEPTION '%.% is set once', TG_TABLE_NAME, column_name USING ERRCODE = 'restrict_violation';
                    END IF;
                END LOOP;
                RETURN NEW;
            END $$;

            -- ShortText of the canonical schemas: 1 to 200 characters without C0 controls or DEL.
            CREATE OR REPLACE FUNCTION signport_short_text(value text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
                SELECT char_length(value) BETWEEN 1 AND 200 AND value !~ '[\x01-\x1f\x7f]'
            $$;
            SQL);
    }

    private function identity(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE tenants (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                name text NOT NULL CHECK (signport_short_text(name)),
                status text NOT NULL CHECK (status IN ('active', 'suspended'))
            );
            CREATE TRIGGER tenants_immutable BEFORE UPDATE ON tenants
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id');

            CREATE TABLE users (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                email citext NOT NULL UNIQUE CHECK (char_length(email) BETWEEN 3 AND 254 AND email::text !~ '[\x01-\x20\x7f]'),
                password text NOT NULL CHECK (password <> ''),
                display_name text NOT NULL CHECK (signport_short_text(display_name)),
                status text NOT NULL CHECK (status IN ('active', 'suspended'))
            );
            CREATE TRIGGER users_immutable BEFORE UPDATE ON users
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id');

            CREATE TABLE tenant_memberships (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL REFERENCES tenants (id),
                user_id uuid NOT NULL REFERENCES users (id),
                role text NOT NULL CHECK (role IN ('signer', 'admin')),
                status text NOT NULL CHECK (status IN ('active', 'revoked')),
                UNIQUE (tenant_id, user_id),
                UNIQUE (tenant_id, id)
            );
            CREATE TRIGGER tenant_memberships_immutable BEFORE UPDATE ON tenant_memberships
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'tenant_id', 'user_id');
            SQL);
    }

    private function documents(): void
    {
        DB::unprepared(<<<'SQL'
            -- The operator-defined, per-tenant list of document type labels (§18.2.1). Titles are never free text.
            CREATE TABLE document_type_labels (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL REFERENCES tenants (id),
                label text NOT NULL CHECK (signport_short_text(label)),
                UNIQUE (tenant_id, id),
                UNIQUE (tenant_id, label)
            );
            CREATE TRIGGER document_type_labels_immutable BEFORE UPDATE ON document_type_labels
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'tenant_id', 'label');

            CREATE TABLE documents (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL REFERENCES tenants (id),
                type_label_id uuid NOT NULL,
                display_label text NOT NULL,
                UNIQUE (tenant_id, id),
                FOREIGN KEY (tenant_id, type_label_id) REFERENCES document_type_labels (tenant_id, id)
            );

            CREATE OR REPLACE FUNCTION documents_label() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.display_label IS DISTINCT FROM (SELECT label FROM public.document_type_labels
                    WHERE id = NEW.type_label_id AND tenant_id = NEW.tenant_id) THEN
                    RAISE EXCEPTION 'a document label is the label of its type' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER documents_label BEFORE INSERT ON documents
                FOR EACH ROW EXECUTE FUNCTION documents_label();
            CREATE TRIGGER documents_immutable BEFORE UPDATE ON documents
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'tenant_id', 'type_label_id', 'display_label');

            CREATE TABLE document_versions (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                document_id uuid NOT NULL,
                version_number integer NOT NULL CHECK (version_number BETWEEN 1 AND 1000000),
                storage_ref text NOT NULL UNIQUE,
                sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
                size_bytes bigint NOT NULL CHECK (size_bytes > 0),
                immutable_at timestamptz,
                UNIQUE (tenant_id, id),
                UNIQUE (document_id, version_number),
                UNIQUE (tenant_id, id, storage_ref, sha256),
                FOREIGN KEY (tenant_id, document_id) REFERENCES documents (tenant_id, id),
                -- The reference can only name this tenant's own original for this version (§16.3).
                CHECK (storage_ref = 'originals/' || tenant_id || '/' || id || '.pdf')
            );

            CREATE OR REPLACE FUNCTION document_versions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.immutable_at IS NOT NULL THEN
                    RAISE EXCEPTION 'an immutable document version never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                IF TG_OP = 'DELETE' THEN
                    RETURN OLD;
                END IF;
                IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.document_id <> OLD.document_id THEN
                    RAISE EXCEPTION 'a document version is never moved' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER document_versions_guard BEFORE UPDATE OR DELETE ON document_versions
                FOR EACH ROW EXECUTE FUNCTION document_versions_guard();
            CREATE TRIGGER document_versions_no_truncate BEFORE TRUNCATE ON document_versions
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    private function signing(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE signing_requests (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                document_version_id uuid NOT NULL,
                signer_membership_id uuid NOT NULL,
                purpose_code text NOT NULL CHECK (purpose_code ~ '^[a-z_]{1,64}$'),
                policy text NOT NULL CHECK (policy IN ('icpbr-pades-rb')),
                status text NOT NULL CHECK (status IN ('open', 'cancelled', 'closed')),
                UNIQUE (tenant_id, id),
                UNIQUE (tenant_id, id, document_version_id),
                FOREIGN KEY (tenant_id, document_version_id) REFERENCES document_versions (tenant_id, id),
                FOREIGN KEY (tenant_id, signer_membership_id) REFERENCES tenant_memberships (tenant_id, id)
            );

            CREATE OR REPLACE FUNCTION signing_requests_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'open' THEN
                        RAISE EXCEPTION 'a signing request starts open' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.document_versions
                        WHERE id = NEW.document_version_id AND immutable_at IS NOT NULL) THEN
                        RAISE EXCEPTION 'only an immutable document version is signed' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF OLD.status <> 'open' OR NEW.status NOT IN ('open', 'cancelled', 'closed') THEN
                    RAISE EXCEPTION 'forbidden signing request transition % to %', OLD.status, NEW.status
                        USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signing_requests_guard BEFORE INSERT OR UPDATE ON signing_requests
                FOR EACH ROW EXECUTE FUNCTION signing_requests_guard();
            CREATE TRIGGER signing_requests_immutable BEFORE UPDATE ON signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_immutable(
                    'id', 'tenant_id', 'document_version_id', 'signer_membership_id', 'purpose_code', 'policy');
            CREATE TRIGGER signing_requests_keep BEFORE DELETE ON signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER signing_requests_no_truncate BEFORE TRUNCATE ON signing_requests
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            CREATE TABLE signing_attempts (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                signing_request_id uuid NOT NULL,
                document_version_id uuid NOT NULL,
                restore_epoch integer NOT NULL CHECK (restore_epoch >= 0),
                integrity_generation bigint NOT NULL CHECK (integrity_generation >= 0),
                status text NOT NULL CHECK (status IN ('preparing', 'awaiting_consent', 'awaiting_signature', 'signing',
                    'reconciliation_required', 'failed', 'cancelled', 'expired')),
                integrity_hold boolean NOT NULL DEFAULT false,
                certificate_sha256 char(64) CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
                certificate_label text CHECK (char_length(certificate_label) BETWEEN 1 AND 500
                    AND certificate_label !~ '[\x01-\x1f\x7f]'),
                origin text NOT NULL CHECK (char_length(origin) <= 255 AND origin ~ '^https://[a-z0-9.-]+(:[0-9]{1,5})?$'),
                expires_at timestamptz NOT NULL,
                cancelled_at timestamptz,
                failure_code text CHECK (failure_code ~ '^[a-z_]{1,64}$'),
                state_version integer NOT NULL DEFAULT 0 CHECK (state_version >= 0),
                UNIQUE (tenant_id, id),
                UNIQUE (tenant_id, id, signing_request_id, document_version_id),
                UNIQUE (tenant_id, id, restore_epoch),
                FOREIGN KEY (tenant_id, signing_request_id, document_version_id)
                    REFERENCES signing_requests (tenant_id, id, document_version_id),
                CHECK (status <> 'reconciliation_required' OR integrity_hold),
                CHECK ((status = 'cancelled') = (cancelled_at IS NOT NULL))
            );
            CREATE UNIQUE INDEX signing_attempts_one_active ON signing_attempts (signing_request_id)
                WHERE status IN ('preparing', 'awaiting_consent', 'awaiting_signature', 'signing', 'reconciliation_required');

            CREATE OR REPLACE FUNCTION signing_attempts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'preparing' OR NEW.integrity_hold OR NEW.state_version <> 0 THEN
                        RAISE EXCEPTION 'a signing attempt starts preparing' USING ERRCODE = 'check_violation';
                    END IF;
                    -- Serializes with a concurrent cancellation of the request (L7).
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
                IF OLD.status IN ('failed', 'cancelled', 'expired') THEN
                    RAISE EXCEPTION 'a terminal attempt never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                IF OLD.integrity_hold AND NOT NEW.integrity_hold THEN
                    RAISE EXCEPTION 'an integrity hold is never lifted' USING ERRCODE = 'restrict_violation';
                END IF;
                -- The other direction of the preparation's certificate check. The table does not exist yet when this
                -- function is created; PL/pgSQL resolves it when it first runs.
                IF NEW.certificate_sha256 IS DISTINCT FROM OLD.certificate_sha256 AND EXISTS (SELECT 1
                    FROM public.engine_preparations WHERE attempt_id = NEW.id AND certificate_sha256 <> NEW.certificate_sha256) THEN
                    RAISE EXCEPTION 'the preparation names another certificate' USING ERRCODE = 'check_violation';
                END IF;
                -- A held attempt never advances towards a signature.
                IF NEW.integrity_hold AND NEW.status <> OLD.status AND NEW.status IN ('awaiting_signature', 'signing') THEN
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
                    ('reconciliation_required', 'failed'), ('reconciliation_required', 'cancelled')
                ) THEN
                    RAISE EXCEPTION 'forbidden signing attempt transition % to %', OLD.status, NEW.status
                        USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.state_version <> OLD.state_version + 1 THEN
                    RAISE EXCEPTION 'a transition advances state_version by one' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signing_attempts_guard BEFORE INSERT OR UPDATE ON signing_attempts
                FOR EACH ROW EXECUTE FUNCTION signing_attempts_guard();
            CREATE TRIGGER signing_attempts_immutable BEFORE UPDATE ON signing_attempts
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'tenant_id', 'signing_request_id',
                    'document_version_id', 'restore_epoch', 'integrity_generation', 'origin', 'expires_at');
            CREATE TRIGGER signing_attempts_set_once BEFORE UPDATE ON signing_attempts
                FOR EACH ROW EXECUTE FUNCTION signport_set_once(
                    'certificate_sha256', 'certificate_label', 'cancelled_at', 'failure_code');
            CREATE TRIGGER signing_attempts_keep BEFORE DELETE ON signing_attempts
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER signing_attempts_no_truncate BEFORE TRUNCATE ON signing_attempts
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    private function engine(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE engine_preparations (
                attempt_id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                signing_request_id uuid NOT NULL,
                document_version_id uuid NOT NULL,
                restore_epoch integer NOT NULL,
                engine_idempotency_key text NOT NULL UNIQUE,
                request_state text NOT NULL CHECK (request_state IN ('reserved', 'bound', 'unresolved', 'historical', 'bound_for_cleanup')),
                request_body_sha256 char(64) NOT NULL CHECK (request_body_sha256 ~ '^[0-9a-f]{64}$'),
                request_material_enc bytea,
                storage_ref text NOT NULL,
                document_sha256 char(64) NOT NULL,
                policy text NOT NULL CHECK (policy IN ('icpbr-pades-rb')),
                digest_algorithm text NOT NULL CHECK (digest_algorithm IN ('SHA-256')),
                signature_algorithm text NOT NULL CHECK (signature_algorithm IN ('RSA_PKCS1_V1_5')),
                requested_expires_at timestamptz NOT NULL,
                first_requested_at timestamptz NOT NULL,
                preparation_id uuid UNIQUE,
                byte_range_digest_b64 text,
                signed_attributes_digest_b64 text,
                certificate_sha256 char(64) CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
                engine_created_at timestamptz,
                expires_at timestamptz,
                cancel_requested_at timestamptz,
                engine_cancel_confirmed_at timestamptz,
                UNIQUE (tenant_id, attempt_id),
                FOREIGN KEY (tenant_id, attempt_id, signing_request_id, document_version_id)
                    REFERENCES signing_attempts (tenant_id, id, signing_request_id, document_version_id),
                FOREIGN KEY (tenant_id, attempt_id, restore_epoch) REFERENCES signing_attempts (tenant_id, id, restore_epoch),
                FOREIGN KEY (tenant_id, document_version_id, storage_ref, document_sha256)
                    REFERENCES document_versions (tenant_id, id, storage_ref, sha256),
                CHECK (engine_idempotency_key = 'att-' || replace(attempt_id::text, '-', '')),
                CHECK ((preparation_id IS NOT NULL) = (request_state IN ('bound', 'bound_for_cleanup')))
            );

            CREATE OR REPLACE FUNCTION engine_preparations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                -- The Engine binds the certificate that the attempt shows (§17.3: another one is an integrity failure).
                IF NEW.certificate_sha256 IS NOT NULL AND EXISTS (SELECT 1 FROM public.signing_attempts
                    WHERE id = NEW.attempt_id AND certificate_sha256 <> NEW.certificate_sha256) THEN
                    RAISE EXCEPTION 'the preparation names another certificate' USING ERRCODE = 'check_violation';
                END IF;
                IF TG_OP = 'INSERT' THEN
                    -- One deadline: the attempt expires when its reservation asks (§9.3).
                    IF NEW.requested_expires_at IS DISTINCT FROM
                        (SELECT expires_at FROM public.signing_attempts WHERE id = NEW.attempt_id) THEN
                        RAISE EXCEPTION 'a reservation has the deadline of its attempt' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NEW.request_state <> 'reserved' OR NEW.request_material_enc IS NULL THEN
                        RAISE EXCEPTION 'a reservation starts reserved, with its request material' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF NEW.request_state <> OLD.request_state AND (OLD.request_state, NEW.request_state) NOT IN (
                    ('reserved', 'bound'), ('reserved', 'unresolved'), ('reserved', 'historical'), ('reserved', 'bound_for_cleanup'),
                    ('unresolved', 'historical'), ('unresolved', 'bound_for_cleanup'), ('historical', 'bound_for_cleanup')
                ) THEN
                    RAISE EXCEPTION 'forbidden reservation transition % to %', OLD.request_state, NEW.request_state
                        USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.request_material_enc IS DISTINCT FROM OLD.request_material_enc
                    AND NOT (NEW.request_material_enc IS NULL AND current_setting('signport.cleanup', true) IS NOT DISTINCT FROM 'request_material'
                        AND EXISTS (SELECT 1 FROM public.signing_attempts WHERE id = OLD.attempt_id AND status IN ('failed', 'cancelled', 'expired'))) THEN
                    RAISE EXCEPTION 'request material only leaves through its cleanup function' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER engine_preparations_guard BEFORE INSERT OR UPDATE ON engine_preparations
                FOR EACH ROW EXECUTE FUNCTION engine_preparations_guard();
            CREATE TRIGGER engine_preparations_immutable BEFORE UPDATE ON engine_preparations
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('attempt_id', 'tenant_id', 'signing_request_id',
                    'document_version_id', 'restore_epoch', 'engine_idempotency_key', 'request_body_sha256', 'storage_ref',
                    'document_sha256', 'policy', 'digest_algorithm', 'signature_algorithm', 'requested_expires_at', 'first_requested_at');
            CREATE TRIGGER engine_preparations_set_once BEFORE UPDATE ON engine_preparations
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('preparation_id', 'byte_range_digest_b64',
                    'signed_attributes_digest_b64', 'certificate_sha256', 'engine_created_at', 'expires_at',
                    'cancel_requested_at', 'engine_cancel_confirmed_at');
            CREATE TRIGGER engine_preparations_keep BEFORE DELETE ON engine_preparations
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER engine_preparations_no_truncate BEFORE TRUNCATE ON engine_preparations
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- Engine request material of a terminal attempt (§18.2.1); the binding hashes and ids stay.
            CREATE OR REPLACE FUNCTION signport_cleanup_request_material(attempt uuid) RETURNS void LANGUAGE plpgsql AS $$
            BEGIN
                IF (SELECT status FROM public.signing_attempts WHERE id = attempt FOR SHARE)
                    NOT IN ('failed', 'cancelled', 'expired') IS NOT FALSE THEN
                    RAISE EXCEPTION 'request material is kept until the attempt is terminal' USING ERRCODE = 'restrict_violation';
                END IF;
                PERFORM set_config('signport.cleanup', 'request_material', true);
                UPDATE public.engine_preparations SET request_material_enc = NULL WHERE attempt_id = attempt;
                PERFORM set_config('signport.cleanup', '', true);
            END $$;

            CREATE TABLE engine_dispatches (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                attempt_id uuid NOT NULL,
                seq integer NOT NULL CHECK (seq >= 1),
                operation text NOT NULL CHECK (operation IN ('create', 'delete')),
                claimed_at timestamptz NOT NULL,
                deadline_at timestamptz NOT NULL,
                outcome text NOT NULL CHECK (outcome IN ('pending', 'unknown', 'created', 'refused', 'conflict', 'retry_later', 'deleted')),
                http_status integer CHECK (http_status BETWEEN 100 AND 599),
                error_code text CHECK (error_code ~ '^[A-Z_]{1,64}$'),
                classified_at timestamptz,
                UNIQUE (tenant_id, id),
                UNIQUE (attempt_id, seq),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES engine_preparations (tenant_id, attempt_id),
                CHECK (deadline_at > claimed_at),
                CHECK ((outcome = 'pending') = (classified_at IS NULL)),
                CHECK (outcome <> 'created' OR operation = 'create'),
                CHECK (outcome <> 'deleted' OR operation = 'delete')
            );
            CREATE UNIQUE INDEX engine_dispatches_one_pending ON engine_dispatches (attempt_id, operation) WHERE outcome = 'pending';

            -- Uncertainty is never erased: only a pending dispatch is classified, once.
            CREATE OR REPLACE FUNCTION engine_dispatches_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.outcome <> 'pending' THEN
                        RAISE EXCEPTION 'a dispatch is claimed as pending' USING ERRCODE = 'check_violation';
                    END IF;
                ELSIF OLD.outcome <> 'pending' THEN
                    RAISE EXCEPTION 'a classified dispatch never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER engine_dispatches_guard BEFORE INSERT OR UPDATE ON engine_dispatches
                FOR EACH ROW EXECUTE FUNCTION engine_dispatches_guard();
            CREATE TRIGGER engine_dispatches_immutable BEFORE UPDATE ON engine_dispatches
                FOR EACH ROW EXECUTE FUNCTION signport_immutable(
                    'id', 'tenant_id', 'attempt_id', 'seq', 'operation', 'claimed_at', 'deadline_at');
            CREATE TRIGGER engine_dispatches_keep BEFORE DELETE ON engine_dispatches
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER engine_dispatches_no_truncate BEFORE TRUNCATE ON engine_dispatches
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            CREATE TABLE engine_observations (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                attempt_id uuid NOT NULL,
                restore_epoch integer NOT NULL CHECK (restore_epoch >= 0),
                request_seq bigint NOT NULL,
                response_seq bigint NOT NULL,
                outcome text NOT NULL CHECK (outcome IN ('observed', 'not_found', 'unavailable', 'invalid')),
                observed_status text CHECK (observed_status IN ('prepared', 'completing', 'completed', 'failed', 'cancelled', 'expired')),
                immutable_fields_sha256 char(64) CHECK (immutable_fields_sha256 ~ '^[0-9a-f]{64}$'),
                observed_at timestamptz NOT NULL,
                -- The state a summary row may cite this observation for; unavailable and invalid are never evidence.
                summary_state text GENERATED ALWAYS AS (
                    CASE outcome WHEN 'observed' THEN observed_status WHEN 'not_found' THEN 'not_found' END) STORED,
                UNIQUE (tenant_id, id),
                UNIQUE (attempt_id, restore_epoch, summary_state, id, response_seq),
                UNIQUE (attempt_id, restore_epoch, summary_state, id, request_seq),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES engine_preparations (tenant_id, attempt_id),
                CHECK (response_seq > request_seq),
                CHECK ((outcome = 'observed') = (observed_status IS NOT NULL))
            );

            -- Append-only; witnesses are protected by the foreign keys that cite them, others after 30 days (§17.3).
            CREATE OR REPLACE FUNCTION engine_observations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    NEW.observed_at := clock_timestamp();
                    RETURN NEW;
                END IF;
                IF TG_OP = 'DELETE' AND OLD.observed_at < clock_timestamp() - interval '30 days' THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'observations are append-only' USING ERRCODE = 'restrict_violation';
            END $$;
            CREATE TRIGGER engine_observations_guard BEFORE INSERT OR UPDATE OR DELETE ON engine_observations
                FOR EACH ROW EXECUTE FUNCTION engine_observations_guard();
            CREATE TRIGGER engine_observations_no_truncate BEFORE TRUNCATE ON engine_observations
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            CREATE TABLE engine_observation_state_summary (
                attempt_id uuid NOT NULL,
                tenant_id uuid NOT NULL,
                restore_epoch integer NOT NULL,
                state text NOT NULL CHECK (state IN ('prepared', 'completing', 'completed', 'failed', 'cancelled', 'expired', 'not_found')),
                earliest_response_seq bigint NOT NULL,
                earliest_witness_id uuid NOT NULL,
                latest_request_seq bigint NOT NULL,
                latest_witness_id uuid NOT NULL,
                PRIMARY KEY (attempt_id, restore_epoch, state),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES engine_preparations (tenant_id, attempt_id),
                FOREIGN KEY (attempt_id, restore_epoch, state, earliest_witness_id, earliest_response_seq)
                    REFERENCES engine_observations (attempt_id, restore_epoch, summary_state, id, response_seq),
                FOREIGN KEY (attempt_id, restore_epoch, state, latest_witness_id, latest_request_seq)
                    REFERENCES engine_observations (attempt_id, restore_epoch, summary_state, id, request_seq)
            );

            -- The minimum only decreases and the maximum only increases, so no detection is ever lost.
            CREATE OR REPLACE FUNCTION engine_observation_state_summary_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.earliest_response_seq > OLD.earliest_response_seq OR NEW.latest_request_seq < OLD.latest_request_seq THEN
                    RAISE EXCEPTION 'an observation summary never forgets' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER engine_observation_state_summary_guard BEFORE UPDATE ON engine_observation_state_summary
                FOR EACH ROW EXECUTE FUNCTION engine_observation_state_summary_guard();
            CREATE TRIGGER engine_observation_state_summary_immutable BEFORE UPDATE ON engine_observation_state_summary
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('attempt_id', 'tenant_id', 'restore_epoch', 'state');
            CREATE TRIGGER engine_observation_state_summary_keep BEFORE DELETE ON engine_observation_state_summary
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER engine_observation_state_summary_no_truncate BEFORE TRUNCATE ON engine_observation_state_summary
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            CREATE TABLE engine_integrity_incidents (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                incident_key char(64) NOT NULL CHECK (incident_key ~ '^[0-9a-f]{64}$'),
                scope text NOT NULL CHECK (scope IN ('attempt', 'global')),
                tenant_id uuid,
                attempt_id uuid,
                kind text NOT NULL CHECK (kind ~ '^[a-z_]{1,64}$'),
                status text NOT NULL CHECK (status IN ('open', 'acknowledged', 'investigating', 'resolved', 'cleared')),
                opened_integrity_generation bigint NOT NULL CHECK (opened_integrity_generation >= 0),
                detected_at timestamptz NOT NULL,
                acknowledged_at timestamptz,
                acknowledged_by text,
                investigating_at timestamptz,
                investigating_by text,
                resolved_at timestamptz,
                resolved_by text,
                resolution text,
                cleared_at timestamptz,
                cleared_by text,
                UNIQUE (tenant_id, id),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES signing_attempts (tenant_id, id),
                CHECK ((scope = 'attempt') = (attempt_id IS NOT NULL AND tenant_id IS NOT NULL)),
                CHECK (scope = 'attempt' OR (attempt_id IS NULL AND tenant_id IS NULL)),
                CHECK ((status = 'cleared') = (cleared_at IS NOT NULL))
            );
            CREATE UNIQUE INDEX engine_integrity_incidents_uncleared ON engine_integrity_incidents (incident_key)
                WHERE status <> 'cleared';

            CREATE OR REPLACE FUNCTION engine_integrity_incidents_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                ranks constant text[] := ARRAY['open', 'acknowledged', 'investigating', 'resolved', 'cleared'];
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'open' THEN
                        RAISE EXCEPTION 'an incident starts open' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF OLD.status = 'cleared' OR array_position(ranks, NEW.status) < array_position(ranks, OLD.status) THEN
                    RAISE EXCEPTION 'incident status only moves forward' USING ERRCODE = 'restrict_violation';
                END IF;
                -- A global clearance requires a recorded resolution first (§17.3).
                IF NEW.status = 'cleared' AND NEW.scope = 'global' AND OLD.status <> 'resolved' THEN
                    RAISE EXCEPTION 'a global incident is resolved before it is cleared' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER engine_integrity_incidents_guard BEFORE INSERT OR UPDATE ON engine_integrity_incidents
                FOR EACH ROW EXECUTE FUNCTION engine_integrity_incidents_guard();
            CREATE TRIGGER engine_integrity_incidents_immutable BEFORE UPDATE ON engine_integrity_incidents
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'incident_key', 'scope', 'tenant_id', 'attempt_id',
                    'kind', 'opened_integrity_generation', 'detected_at');
            CREATE TRIGGER engine_integrity_incidents_set_once BEFORE UPDATE ON engine_integrity_incidents
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('acknowledged_at', 'acknowledged_by', 'investigating_at',
                    'investigating_by', 'resolved_at', 'resolved_by', 'resolution');
            CREATE TRIGGER engine_integrity_incidents_keep BEFORE DELETE ON engine_integrity_incidents
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER engine_integrity_incidents_no_truncate BEFORE TRUNCATE ON engine_integrity_incidents
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            CREATE TABLE engine_incident_evidence (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                incident_id uuid NOT NULL REFERENCES engine_integrity_incidents (id),
                observation_id uuid REFERENCES engine_observations (id),
                kind text NOT NULL CHECK (kind ~ '^[a-z_]{1,64}$'),
                recorded_at timestamptz NOT NULL,
                details jsonb NOT NULL DEFAULT '{}' CHECK ((jsonb_typeof(details) = 'object' AND details - ARRAY[
                    'from_state', 'to_state', 'field', 'dispatch_id', 'authorization_id', 'consumed_before_detection'
                ] = '{}'::jsonb) IS TRUE)
            );

            -- Evidence of an attempt-scoped incident cites only observations of that attempt (§31.3).
            CREATE OR REPLACE FUNCTION engine_incident_evidence_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.observation_id IS NOT NULL AND EXISTS (
                    SELECT 1 FROM public.engine_integrity_incidents i, public.engine_observations o
                    WHERE i.id = NEW.incident_id AND o.id = NEW.observation_id
                        AND i.scope = 'attempt' AND o.attempt_id <> i.attempt_id) THEN
                    RAISE EXCEPTION 'the observation belongs to another attempt' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER engine_incident_evidence_guard BEFORE INSERT ON engine_incident_evidence
                FOR EACH ROW EXECUTE FUNCTION engine_incident_evidence_guard();
            CREATE TRIGGER engine_incident_evidence_keep BEFORE UPDATE OR DELETE ON engine_incident_evidence
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER engine_incident_evidence_no_truncate BEFORE TRUNCATE ON engine_incident_evidence
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    private function consent(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE consents (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                attempt_id uuid NOT NULL UNIQUE,
                restore_epoch integer NOT NULL,
                manifest_enc bytea,
                manifest_sha256 char(64) NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
                accepted_at timestamptz NOT NULL,
                withdrawn_at timestamptz,
                UNIQUE (tenant_id, id),
                UNIQUE (tenant_id, attempt_id, manifest_sha256),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES signing_attempts (tenant_id, id),
                FOREIGN KEY (tenant_id, attempt_id, restore_epoch) REFERENCES signing_attempts (tenant_id, id, restore_epoch)
            );

            CREATE OR REPLACE FUNCTION consents_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.manifest_enc IS NULL OR NEW.withdrawn_at IS NOT NULL THEN
                        RAISE EXCEPTION 'a consent is recorded with its manifest' USING ERRCODE = 'check_violation';
                    END IF;
                    IF (SELECT status FROM public.signing_attempts WHERE id = NEW.attempt_id FOR SHARE)
                        IS DISTINCT FROM 'awaiting_consent' THEN
                        RAISE EXCEPTION 'consent is given to an attempt that awaits it' USING ERRCODE = 'check_violation';
                    END IF;
                    -- What the manifest shows is what the Engine bound.
                    IF NOT EXISTS (SELECT 1 FROM public.signing_attempts a JOIN public.engine_preparations p ON p.attempt_id = a.id
                        WHERE a.id = NEW.attempt_id AND p.request_state = 'bound' AND p.certificate_sha256 = a.certificate_sha256) THEN
                        RAISE EXCEPTION 'consent needs the bound certificate of the attempt' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF NEW.manifest_enc IS DISTINCT FROM OLD.manifest_enc
                    AND NOT (NEW.manifest_enc IS NULL AND current_setting('signport.cleanup', true) IS NOT DISTINCT FROM 'manifest'
                        AND EXISTS (SELECT 1 FROM public.signing_attempts WHERE id = OLD.attempt_id AND status IN ('failed', 'cancelled', 'expired'))) THEN
                    RAISE EXCEPTION 'a manifest only leaves through its cleanup function' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER consents_guard BEFORE INSERT OR UPDATE ON consents
                FOR EACH ROW EXECUTE FUNCTION consents_guard();
            CREATE TRIGGER consents_immutable BEFORE UPDATE ON consents
                FOR EACH ROW EXECUTE FUNCTION signport_immutable(
                    'id', 'tenant_id', 'attempt_id', 'restore_epoch', 'manifest_sha256', 'accepted_at');
            CREATE TRIGGER consents_set_once BEFORE UPDATE ON consents
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('withdrawn_at');
            CREATE TRIGGER consents_keep BEFORE DELETE ON consents
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER consents_no_truncate BEFORE TRUNCATE ON consents
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- The manifest of a terminal attempt is deleted and its hash kept (§18.2.1).
            CREATE OR REPLACE FUNCTION signport_cleanup_manifest(attempt uuid) RETURNS void LANGUAGE plpgsql AS $$
            BEGIN
                IF (SELECT status FROM public.signing_attempts WHERE id = attempt FOR SHARE)
                    NOT IN ('failed', 'cancelled', 'expired') IS NOT FALSE THEN
                    RAISE EXCEPTION 'a manifest is kept until the attempt is terminal' USING ERRCODE = 'restrict_violation';
                END IF;
                PERFORM set_config('signport.cleanup', 'manifest', true);
                UPDATE public.consents SET manifest_enc = NULL WHERE attempt_id = attempt;
                PERFORM set_config('signport.cleanup', '', true);
            END $$;
            SQL);
    }

    private function authorization(): void
    {
        DB::unprepared(<<<'SQL'
            -- Key material of both keyrings stays in files (§15.1); these rows only name it.
            CREATE TABLE response_sealing_keys (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                status text NOT NULL CHECK (status IN ('active', 'decrypt_only', 'destroyed')),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                retire_after timestamptz
            );
            CREATE UNIQUE INDEX response_sealing_keys_one_active ON response_sealing_keys ((true)) WHERE status = 'active';

            CREATE TABLE idempotency_hmac_keys (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                status text NOT NULL CHECK (status IN ('active', 'lookup_only', 'destroyed')),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            CREATE UNIQUE INDEX idempotency_hmac_keys_one_active ON idempotency_hmac_keys ((true)) WHERE status = 'active';

            CREATE TABLE local_authorizations (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                attempt_id uuid NOT NULL,
                restore_epoch integer NOT NULL,
                jti uuid NOT NULL UNIQUE,
                signing_key_id uuid NOT NULL,
                kid text NOT NULL,
                claims_sha256 char(64) NOT NULL CHECK (claims_sha256 ~ '^[0-9a-f]{64}$'),
                manifest_sha256 char(64) NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
                status text NOT NULL CHECK (status IN ('issued', 'consumed', 'revoked', 'expired')),
                revocation_reason text CHECK (revocation_reason IN ('user_cancelled', 'attempt_cancelled', 'superseded',
                    'security', 'key_revoked', 'restore_recovery', 'integrity_hold', 'authority_revoked')),
                issued_at timestamptz NOT NULL,
                not_before timestamptz NOT NULL,
                expires_at timestamptz NOT NULL,
                consumed_at timestamptz,
                consume_request_id uuid UNIQUE,
                revoked_at timestamptz,
                expired_at timestamptz,
                sealed_response bytea,
                sealed_response_key_id uuid REFERENCES response_sealing_keys (id),
                UNIQUE (tenant_id, id),
                FOREIGN KEY (tenant_id, attempt_id) REFERENCES signing_attempts (tenant_id, id),
                FOREIGN KEY (tenant_id, attempt_id, restore_epoch) REFERENCES signing_attempts (tenant_id, id, restore_epoch),
                FOREIGN KEY (signing_key_id, kid) REFERENCES authorization_signing_keys (id, kid),
                -- An authorization carries the manifest that was consented to for this attempt.
                FOREIGN KEY (tenant_id, attempt_id, manifest_sha256) REFERENCES consents (tenant_id, attempt_id, manifest_sha256),
                CHECK (expires_at > issued_at AND expires_at - issued_at <= interval '300 seconds'),
                CHECK (expires_at - not_before <= interval '300 seconds'),
                CHECK ((consumed_at IS NULL) = (consume_request_id IS NULL)),
                CHECK ((status = 'consumed') = (consumed_at IS NOT NULL)),
                CHECK ((status = 'revoked') = (revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)),
                CHECK ((status = 'expired') = (expired_at IS NOT NULL)),
                CHECK (status = 'issued' OR sealed_response IS NULL),
                CHECK ((sealed_response IS NULL) = (sealed_response_key_id IS NULL))
            );
            CREATE UNIQUE INDEX local_authorizations_one_usable ON local_authorizations (attempt_id)
                WHERE status IN ('issued', 'consumed');
            CREATE INDEX local_authorizations_issued_by_key ON local_authorizations (signing_key_id, id) WHERE status = 'issued';

            CREATE OR REPLACE FUNCTION local_authorizations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'issued' THEN
                        RAISE EXCEPTION 'an authorization starts issued' USING ERRCODE = 'check_violation';
                    END IF;
                    -- Only the active key signs (§14.1). The row lock (L3) serializes with every key transaction.
                    IF (SELECT status FROM public.authorization_signing_keys WHERE id = NEW.signing_key_id FOR SHARE)
                        IS DISTINCT FROM 'active' THEN
                        RAISE EXCEPTION 'only the active signing key issues' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF OLD.status <> 'issued' THEN
                    RAISE EXCEPTION 'a terminal authorization never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                -- While issued, the sealed response is written once and can only be removed.
                IF OLD.sealed_response IS NOT NULL AND NEW.sealed_response IS NOT NULL
                    AND (NEW.sealed_response <> OLD.sealed_response OR NEW.sealed_response_key_id <> OLD.sealed_response_key_id) THEN
                    RAISE EXCEPTION 'a sealed response is never replaced' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER local_authorizations_guard BEFORE INSERT OR UPDATE ON local_authorizations
                FOR EACH ROW EXECUTE FUNCTION local_authorizations_guard();
            CREATE TRIGGER local_authorizations_immutable BEFORE UPDATE ON local_authorizations
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'tenant_id', 'attempt_id', 'restore_epoch', 'jti',
                    'signing_key_id', 'kid', 'claims_sha256', 'manifest_sha256', 'issued_at', 'not_before', 'expires_at');
            CREATE TRIGGER local_authorizations_keep BEFORE DELETE ON local_authorizations
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER local_authorizations_no_truncate BEFORE TRUNCATE ON local_authorizations
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- Retirement requires that no issued authorization still depends on the key (§14.3), whoever asks.
            CREATE OR REPLACE FUNCTION authorization_signing_keys_retirement() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.local_authorizations WHERE signing_key_id = NEW.id AND status = 'issued') THEN
                    RAISE EXCEPTION 'a key with issued authorizations is not retired' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER authorization_signing_keys_retirement BEFORE UPDATE ON authorization_signing_keys
                FOR EACH ROW WHEN (NEW.status = 'retired' AND OLD.status <> 'retired')
                EXECUTE FUNCTION authorization_signing_keys_retirement();

            CREATE TABLE idempotency_records (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                scope text NOT NULL CHECK (scope IN ('issue', 'revoke')),
                tenant_id uuid NOT NULL,
                membership_id uuid NOT NULL,
                hmac_key_id uuid NOT NULL REFERENCES idempotency_hmac_keys (id),
                key_hash char(64) NOT NULL CHECK (key_hash ~ '^[0-9a-f]{64}$'),
                request_fingerprint char(64) NOT NULL CHECK (request_fingerprint ~ '^[0-9a-f]{64}$'),
                -- Both are filled in the transaction that inserts the record (L2 comes before L11).
                authorization_id uuid,
                response_status integer CHECK (response_status BETWEEN 100 AND 599),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                expires_at timestamptz NOT NULL,
                UNIQUE (tenant_id, id),
                UNIQUE (scope, membership_id, hmac_key_id, key_hash),
                FOREIGN KEY (tenant_id, membership_id) REFERENCES tenant_memberships (tenant_id, id),
                FOREIGN KEY (tenant_id, authorization_id) REFERENCES local_authorizations (tenant_id, id),
                CHECK (expires_at > created_at)
            );
            CREATE TRIGGER idempotency_records_immutable BEFORE UPDATE ON idempotency_records
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'scope', 'tenant_id', 'membership_id', 'hmac_key_id',
                    'key_hash', 'request_fingerprint', 'created_at', 'expires_at');
            CREATE TRIGGER idempotency_records_set_once BEFORE UPDATE ON idempotency_records
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('authorization_id', 'response_status');

            -- Both secret lifecycles only move forward, and nothing referenced is destroyed (§15.1).
            CREATE OR REPLACE FUNCTION response_sealing_keys_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.id <> OLD.id OR (NEW.status <> OLD.status AND (OLD.status = 'destroyed' OR NEW.status = 'active')) THEN
                    RAISE EXCEPTION 'a sealing key only loses uses' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.status = 'destroyed' AND EXISTS (SELECT 1 FROM public.local_authorizations
                    WHERE sealed_response_key_id = NEW.id AND sealed_response IS NOT NULL) THEN
                    RAISE EXCEPTION 'a referenced sealing key is not destroyed' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER response_sealing_keys_guard BEFORE UPDATE ON response_sealing_keys
                FOR EACH ROW EXECUTE FUNCTION response_sealing_keys_guard();
            CREATE TRIGGER response_sealing_keys_keep BEFORE DELETE ON response_sealing_keys
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();

            CREATE OR REPLACE FUNCTION idempotency_hmac_keys_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.id <> OLD.id OR (NEW.status <> OLD.status AND (OLD.status = 'destroyed' OR NEW.status = 'active')) THEN
                    RAISE EXCEPTION 'an HMAC secret only loses uses' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.status = 'destroyed' AND EXISTS (SELECT 1 FROM public.idempotency_records
                    WHERE hmac_key_id = NEW.id AND expires_at > clock_timestamp()) THEN
                    RAISE EXCEPTION 'an HMAC secret with live records is not destroyed' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER idempotency_hmac_keys_guard BEFORE UPDATE ON idempotency_hmac_keys
                FOR EACH ROW EXECUTE FUNCTION idempotency_hmac_keys_guard();
            CREATE TRIGGER idempotency_hmac_keys_keep BEFORE DELETE ON idempotency_hmac_keys
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    private function audit(): void
    {
        DB::unprepared(<<<'SQL'
            -- No foreign keys on purpose: no KEY SHARE locks on decision rows (§8.3).
            CREATE TABLE audit_events (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                occurred_at timestamptz NOT NULL,
                tenant_id uuid,
                actor_type text NOT NULL CHECK (actor_type IN ('operator', 'system', 'user', 'capability')),
                actor_id uuid,
                event_type text NOT NULL CHECK (event_type IN (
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
                    'audit.retention_run')),
                target_type text NOT NULL CHECK (target_type IN ('installation', 'key', 'authorization', 'attempt', 'incident', 'audit')),
                target_id text CHECK (target_id ~ '^[A-Za-z0-9._-]{1,64}$'),
                result text NOT NULL CHECK (result IN ('success', 'refused', 'unknown')),
                error_code text CHECK (error_code ~ '^[A-Z_]{1,64}$'),
                correlation_id uuid,
                -- A closed allow-list of ids, reasons, codes and hashes; never a token, claim, manifest or label.
                details jsonb NOT NULL DEFAULT '{}' CHECK ((jsonb_typeof(details) = 'object' AND details - ARRAY[
                    'kid', 'reason', 'instance_id', 'environment', 'recovery_id', 'restore_epoch', 'integrity_generation',
                    'incident_key', 'kind', 'manifest_sha256', 'claims_sha256', 'jti', 'authorization_id', 'attempt_id',
                    'phase', 'source_prefix', 'mode', 'count', 'cutoff', 'acceptance_id'
                ] = '{}'::jsonb) IS TRUE)
            );
            CREATE INDEX audit_events_occurred_at ON audit_events (occurred_at);

            -- The database clock stamps every event. Rows are never changed, and only the retention role removes
            -- rows older than the floor, whatever cutoff it asks for.
            CREATE OR REPLACE FUNCTION audit_events_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    NEW.occurred_at := clock_timestamp();
                    RETURN NEW;
                END IF;
                IF TG_OP = 'DELETE' AND current_user = 'signport_audit_retention'
                    AND OLD.occurred_at < clock_timestamp() - interval '90 days' THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'audit events are append-only' USING ERRCODE = 'restrict_violation';
            END $$;
            CREATE TRIGGER audit_events_guard BEFORE INSERT OR UPDATE OR DELETE ON audit_events
                FOR EACH ROW EXECUTE FUNCTION audit_events_guard();
            CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM PUBLIC, CURRENT_USER;

            -- The role is provisioned by the operator (README); creating it needs a privilege the Hub does not hold.
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'signport_audit_retention') THEN
                    GRANT USAGE ON SCHEMA public TO signport_audit_retention;
                    GRANT SELECT, INSERT, DELETE ON audit_events TO signport_audit_retention;
                END IF;
            END $$;
            SQL);
    }
};
