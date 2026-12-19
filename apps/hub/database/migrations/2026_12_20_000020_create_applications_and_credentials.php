<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-3 part A (ADR-0020, MD-06): integration applications and their credentials, in tables of their own. An
// application belongs to one tenant; it never gains a user, a session or a membership. A credential stores only the
// SHA-256 of its secret. Sandbox is the only environment, enforced here and not only in code. The audit catalogue
// already holds the event names (migration 000008), so this file does not touch it.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE OR REPLACE FUNCTION signport_distinct_items(items text[]) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
                SELECT cardinality(items) = (SELECT count(DISTINCT item) FROM unnest(items) AS item)
            $$;

            CREATE TABLE applications (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL REFERENCES tenants (id),
                name text NOT NULL CHECK (signport_short_text(name)),
                description text CHECK (description IS NULL OR signport_short_text(description)),
                environment text NOT NULL DEFAULT 'sandbox' CHECK (environment = 'sandbox'),
                status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
                created_by_user_id uuid NOT NULL REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                UNIQUE (tenant_id, id),
                -- Two applications of a workspace cannot be told apart by name.
                UNIQUE (tenant_id, name)
            );
            CREATE INDEX applications_tenant ON applications (tenant_id, created_at);
            -- Identity, owner and environment are set once. A disabled application never becomes active again: its
            -- credentials were revoked with it, and a new application is a new identity.
            CREATE TRIGGER applications_immutable BEFORE UPDATE ON applications
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('id', 'tenant_id', 'environment', 'created_by_user_id', 'created_at');
            CREATE OR REPLACE FUNCTION applications_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.status = 'disabled' AND NEW.status <> 'disabled' THEN
                    RAISE EXCEPTION 'a disabled application stays disabled' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER applications_guard BEFORE UPDATE ON applications
                FOR EACH ROW EXECUTE FUNCTION applications_guard();
            CREATE TRIGGER applications_keep BEFORE DELETE ON applications
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER applications_no_truncate BEFORE TRUNCATE ON applications
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- The exact addresses a signer may be sent back to. Compared byte for byte, never by prefix or pattern.
            CREATE TABLE application_return_urls (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                tenant_id uuid NOT NULL,
                application_id uuid NOT NULL,
                url text NOT NULL CHECK (char_length(url) BETWEEN 9 AND 2048 AND url ~ '^https://[^/?#@\s]+([/?][^#\s]*)?$'),
                created_at timestamptz NOT NULL DEFAULT now(),
                FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id),
                UNIQUE (application_id, url)
            );
            CREATE TRIGGER application_return_urls_immutable BEFORE UPDATE ON application_return_urls
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();

            CREATE TABLE application_credentials (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                -- The part of the token that is not secret: it finds the row, and proves nothing.
                public_id text NOT NULL UNIQUE CHECK (public_id ~ '^[a-z0-9]{16}$'),
                tenant_id uuid NOT NULL,
                application_id uuid NOT NULL,
                environment text NOT NULL DEFAULT 'sandbox' CHECK (environment = 'sandbox'),
                label text NOT NULL CHECK (signport_short_text(label)),
                secret_sha256 bytea NOT NULL CHECK (octet_length(secret_sha256) = 32),
                scopes text[] NOT NULL CHECK (
                    cardinality(scopes) BETWEEN 1 AND 6
                    AND scopes <@ ARRAY['documents:read', 'documents:write', 'requests:read', 'requests:write', 'artifacts:read', 'webhooks:manage']::text[]
                    AND signport_distinct_items(scopes)),
                status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
                expires_at timestamptz,
                last_used_at timestamptz,
                -- The credential this one replaced when it was created by a rotation; the old one stays usable until revoked.
                rotated_from_id uuid,
                created_by_user_id uuid NOT NULL REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT now(),
                revoked_at timestamptz,
                revoked_by_user_id uuid REFERENCES users (id),
                FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id),
                UNIQUE (tenant_id, id),
                -- The credential that a rotation replaced belongs to the same tenant and the same application.
                UNIQUE (tenant_id, application_id, id),
                FOREIGN KEY (tenant_id, application_id, rotated_from_id) REFERENCES application_credentials (tenant_id, application_id, id),
                CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
                CHECK (expires_at IS NULL OR expires_at > created_at)
            );
            CREATE INDEX application_credentials_application ON application_credentials (application_id, created_at);

            -- At most two usable credentials per application, whatever the callers do concurrently: the application
            -- row is locked first, so two inserts for it are serialized and the second one counts the first.
            CREATE OR REPLACE FUNCTION application_credentials_limit() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                usable integer;
                owner_status text;
            BEGIN
                SELECT status INTO owner_status FROM public.applications
                    WHERE id = NEW.application_id AND tenant_id = NEW.tenant_id FOR NO KEY UPDATE;
                IF owner_status IS DISTINCT FROM 'active' THEN
                    RAISE EXCEPTION 'credentials belong to an active application' USING ERRCODE = 'check_violation';
                END IF;
                SELECT count(*) INTO usable FROM public.application_credentials
                    WHERE application_id = NEW.application_id AND status = 'active' AND (expires_at IS NULL OR expires_at > now());
                IF usable >= 2 THEN
                    -- SP001 is this limit and nothing else: the Hub tells it from every other refusal by this code, never by the text.
                    RAISE EXCEPTION 'an application has at most two usable credentials' USING ERRCODE = 'SP001';
                END IF;
                IF NEW.status <> 'active' OR NEW.revoked_at IS NOT NULL OR NEW.last_used_at IS NOT NULL THEN
                    RAISE EXCEPTION 'a credential starts active and unused' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER application_credentials_limit BEFORE INSERT ON application_credentials
                FOR EACH ROW EXECUTE FUNCTION application_credentials_limit();

            -- Only use and revocation change a credential; revocation is final.
            CREATE TRIGGER application_credentials_immutable BEFORE UPDATE ON application_credentials
                FOR EACH ROW EXECUTE FUNCTION signport_immutable(
                    'id', 'public_id', 'tenant_id', 'application_id', 'environment', 'label', 'secret_sha256', 'scopes', 'expires_at',
                    'rotated_from_id', 'created_by_user_id', 'created_at');
            CREATE OR REPLACE FUNCTION application_credentials_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.status = 'revoked' AND (NEW.status <> 'revoked' OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
                    OR NEW.revoked_by_user_id IS DISTINCT FROM OLD.revoked_by_user_id) THEN
                    RAISE EXCEPTION 'a revoked credential stays revoked' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER application_credentials_guard BEFORE UPDATE ON application_credentials
                FOR EACH ROW EXECUTE FUNCTION application_credentials_guard();
            CREATE TRIGGER application_credentials_keep BEFORE DELETE ON application_credentials
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER application_credentials_no_truncate BEFORE TRUNCATE ON application_credentials
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('applications and credentials are not reversible');
    }
};
