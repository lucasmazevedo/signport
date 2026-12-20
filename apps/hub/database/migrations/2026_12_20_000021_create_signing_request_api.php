<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-3 Part B (ADR-0020, MD-05): the invited state of a signing request and what the public API records around it.
// Additive: the P1.5 request table keeps its columns and every existing transition; it only gains `awaiting_signer`,
// in which no signer is bound yet. Expiry is not a stored state: it is read from the clock under the row lock.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE signing_requests ALTER COLUMN signer_membership_id DROP NOT NULL;
            ALTER TABLE signing_requests DROP CONSTRAINT signing_requests_status_check;
            ALTER TABLE signing_requests ADD CONSTRAINT signing_requests_status_check
                CHECK (status IN ('awaiting_signer', 'open', 'cancelled', 'closed'));
            ALTER TABLE signing_requests ADD CONSTRAINT signing_requests_signer_bound
                CHECK (status NOT IN ('open', 'closed') OR signer_membership_id IS NOT NULL);

            CREATE TABLE application_documents (
                tenant_id uuid NOT NULL,
                application_id uuid NOT NULL,
                document_id uuid NOT NULL,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                PRIMARY KEY (application_id, document_id),
                FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id),
                FOREIGN KEY (tenant_id, document_id) REFERENCES documents (tenant_id, id)
            );

            -- The one basis of an application's access to a document: never moved and never removed.
            CREATE TRIGGER application_documents_keep BEFORE UPDATE OR DELETE ON application_documents
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();

            CREATE TABLE application_signing_requests (
                request_id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                application_id uuid NOT NULL,
                credential_id uuid NOT NULL,
                external_reference text CHECK (external_reference ~ '^[A-Za-z0-9._:-]{1,128}$'),
                return_url text CHECK (char_length(return_url) BETWEEN 9 AND 2048),
                signer_email_sealed text NOT NULL CHECK (char_length(signer_email_sealed) BETWEEN 1 AND 4096),
                signer_email_hmac bytea NOT NULL CHECK (octet_length(signer_email_hmac) = 32),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                expires_at timestamptz NOT NULL,
                cancelled_at timestamptz,
                cancelled_by text CHECK (cancelled_by IN ('application', 'user')),
                UNIQUE (tenant_id, request_id),
                FOREIGN KEY (tenant_id, request_id) REFERENCES signing_requests (tenant_id, id),
                FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id),
                FOREIGN KEY (tenant_id, application_id, credential_id)
                    REFERENCES application_credentials (tenant_id, application_id, id),
                CHECK (expires_at > created_at),
                CHECK ((cancelled_at IS NULL) = (cancelled_by IS NULL))
            );
            CREATE INDEX application_signing_requests_listing ON application_signing_requests (tenant_id, request_id DESC);
            CREATE TRIGGER application_signing_requests_immutable BEFORE UPDATE ON application_signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('request_id', 'tenant_id', 'application_id', 'credential_id',
                    'external_reference', 'return_url', 'signer_email_sealed', 'signer_email_hmac', 'created_at', 'expires_at');
            CREATE TRIGGER application_signing_requests_cancel_once BEFORE UPDATE ON application_signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('cancelled_at', 'cancelled_by');

            -- The link sent to the invited person. Only its SHA-256 exists; one is usable at a time.
            CREATE TABLE signing_invitations (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                request_id uuid NOT NULL,
                token_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
                issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                revoked_at timestamptz,
                claimed_at timestamptz,
                FOREIGN KEY (tenant_id, request_id) REFERENCES application_signing_requests (tenant_id, request_id),
                CHECK (revoked_at IS NULL OR claimed_at IS NULL)
            );
            CREATE UNIQUE INDEX signing_invitations_one_usable ON signing_invitations (request_id)
                WHERE revoked_at IS NULL AND claimed_at IS NULL;
            CREATE TRIGGER signing_invitations_immutable BEFORE UPDATE ON signing_invitations
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'tenant_id', 'request_id', 'token_sha256', 'issued_at');
            CREATE TRIGGER signing_invitations_once BEFORE UPDATE ON signing_invitations
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('revoked_at', 'claimed_at');
            CREATE TRIGGER signing_invitations_keep BEFORE DELETE ON signing_invitations
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();

            -- The P1.5 guard with the invited state added. A signer is bound once, never to a request past its expiry.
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
                IF NOT ((OLD.status = 'open' AND NEW.status IN ('open', 'cancelled', 'closed'))
                    OR (OLD.status = 'awaiting_signer' AND NEW.status IN ('awaiting_signer', 'open', 'cancelled'))) THEN
                    RAISE EXCEPTION 'forbidden signing request transition % to %', OLD.status, NEW.status
                        USING ERRCODE = 'restrict_violation';
                END IF;
                IF OLD.status = 'awaiting_signer' AND NEW.status = 'open' THEN
                    IF NOT EXISTS (SELECT 1 FROM public.application_signing_requests
                        WHERE request_id = NEW.id AND expires_at > clock_timestamp()) THEN
                        RAISE EXCEPTION 'an expired invitation is not claimed' USING ERRCODE = 'restrict_violation';
                    END IF;
                    -- In one transaction the acceptance locks the request row first (as a cancellation does), marks its
                    -- invitation claimed, then opens the request.
                    IF NOT EXISTS (SELECT 1 FROM public.signing_invitations
                        WHERE request_id = NEW.id AND claimed_at IS NOT NULL AND revoked_at IS NULL) THEN
                        RAISE EXCEPTION 'a request is opened only by a claimed invitation' USING ERRCODE = 'restrict_violation';
                    END IF;
                    -- A backstop for what the acceptance must have checked under its own locks.
                    IF NOT EXISTS (SELECT 1 FROM public.application_signing_requests a
                        JOIN public.applications p ON p.tenant_id = a.tenant_id AND p.id = a.application_id
                        JOIN public.tenants t ON t.id = a.tenant_id
                        JOIN public.document_versions v ON v.tenant_id = a.tenant_id AND v.id = NEW.document_version_id
                        JOIN public.documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id
                        WHERE a.request_id = NEW.id AND p.status = 'active' AND t.status = 'active' AND d.archived_at IS NULL
                        FOR SHARE OF d) THEN
                        RAISE EXCEPTION 'this invitation can no longer be claimed' USING ERRCODE = 'restrict_violation';
                    END IF;
                END IF;
                IF OLD.status = 'awaiting_signer' AND NEW.status <> 'open' AND NEW.signer_membership_id IS NOT NULL THEN
                    RAISE EXCEPTION 'a signer is bound only by opening the request' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            DROP TRIGGER signing_requests_immutable ON signing_requests;
            CREATE TRIGGER signing_requests_immutable BEFORE UPDATE ON signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_immutable(
                    'id', 'tenant_id', 'document_version_id', 'purpose_code', 'policy');
            CREATE TRIGGER signing_requests_signer_once BEFORE UPDATE ON signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('signer_membership_id');

            -- Every cancellation, whoever makes it (the application, the Console, the signer), is dated once and gives the
            -- reserved use back once.
            CREATE OR REPLACE FUNCTION signing_requests_cancelled() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                UPDATE public.application_signing_requests SET cancelled_at = clock_timestamp(), cancelled_by = 'user'
                    WHERE request_id = NEW.id AND cancelled_at IS NULL;
                UPDATE public.signing_usage SET state = 'released', settled_at = clock_timestamp()
                    WHERE request_id = NEW.id AND state = 'reserved';
                UPDATE public.signing_invitations SET revoked_at = clock_timestamp()
                    WHERE request_id = NEW.id AND revoked_at IS NULL AND claimed_at IS NULL;
                RETURN NULL;
            END $$;
            CREATE TRIGGER signing_requests_cancelled AFTER UPDATE OF status ON signing_requests
                FOR EACH ROW WHEN (NEW.status = 'cancelled' AND OLD.status <> 'cancelled')
                EXECUTE FUNCTION signing_requests_cancelled();

            -- The expiry of an invitation request stays its deadline after the acceptance: no attempt starts past it.
            CREATE OR REPLACE FUNCTION signing_attempts_within_invitation() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM public.application_signing_requests WHERE request_id = NEW.signing_request_id) THEN
                    RETURN NEW;
                END IF;
                -- Held until the attempt commits: an archive at the deadline waits and then sees the attempt.
                IF NOT EXISTS (SELECT 1 FROM public.document_versions v
                    JOIN public.documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id
                    WHERE v.tenant_id = NEW.tenant_id AND v.id = NEW.document_version_id AND d.archived_at IS NULL
                    FOR SHARE OF d) THEN
                    RAISE EXCEPTION 'the document is archived' USING ERRCODE = 'restrict_violation';
                END IF;
                IF EXISTS (SELECT 1 FROM public.application_signing_requests
                    WHERE request_id = NEW.signing_request_id AND expires_at <= clock_timestamp()) THEN
                    RAISE EXCEPTION 'the signing request has expired' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signing_attempts_within_invitation BEFORE INSERT ON signing_attempts
                FOR EACH ROW EXECUTE FUNCTION signing_attempts_within_invitation();

            -- Idempotency of the public API: bound to tenant, application, operation and key; the content is a keyed
            -- hash. The stored answer never holds a token, a link or an address. Rows older than their window are
            -- replaced by the next use of the key.
            CREATE TABLE api_idempotency_records (
                tenant_id uuid NOT NULL,
                application_id uuid NOT NULL,
                operation text NOT NULL CHECK (operation IN ('documents.create', 'documents.add_version', 'signing_requests.create')),
                idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9_-]{16,128}$'),
                content_hmac bytea NOT NULL CHECK (octet_length(content_hmac) = 32),
                -- Member names only: a value the contract accepts is never refused for what it happens to spell.
                response jsonb NOT NULL CHECK (jsonb_typeof(response) = 'object' AND octet_length(response::text) <= 8192
                    AND NOT response ?| ARRAY['signing_url', 'signer_email', 'token', 'secret']),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                expires_at timestamptz NOT NULL,
                PRIMARY KEY (tenant_id, application_id, operation, idempotency_key),
                FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id)
            );

            -- Technical usage of signing requests (entitlement): counted once per request, no price and no money.
            CREATE TABLE signing_usage (
                request_id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                state text NOT NULL CHECK (state IN ('reserved', 'captured', 'released')),
                reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                settled_at timestamptz,
                FOREIGN KEY (tenant_id, request_id) REFERENCES signing_requests (tenant_id, id),
                CHECK ((state = 'reserved') = (settled_at IS NULL))
            );
            CREATE INDEX signing_usage_tenant ON signing_usage (tenant_id, state);
            CREATE TRIGGER signing_usage_immutable BEFORE UPDATE ON signing_usage
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('request_id', 'tenant_id', 'reserved_at');
            CREATE TRIGGER signing_usage_settled_once BEFORE UPDATE ON signing_usage
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('settled_at');
            CREATE TRIGGER signing_usage_keep BEFORE DELETE ON signing_usage
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();

            -- The deployment the installation serves as, written at its initialization and never changed (architecture §8.2).
            CREATE TABLE deployment_record (
                singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
                deployment text NOT NULL CHECK (deployment IN ('self_hosted', 'cloud')),
                recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            CREATE TRIGGER deployment_record_keep BEFORE UPDATE OR DELETE ON deployment_record
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER deployment_record_keep_all BEFORE TRUNCATE ON deployment_record
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('signing requests are not reversible');
    }
};
