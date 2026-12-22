<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-4a: a person invites another from the App. It is the invitation of MVP-3 (same tables, same single-use link, same
// acceptance, expiry and cancellation) with a person as its origin instead of an application: exactly one of the two.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE application_signing_requests ALTER COLUMN application_id DROP NOT NULL;
            ALTER TABLE application_signing_requests ALTER COLUMN credential_id DROP NOT NULL;
            ALTER TABLE application_signing_requests ADD COLUMN created_by_user_id uuid;
            ALTER TABLE application_signing_requests ADD CONSTRAINT application_signing_requests_creator
                FOREIGN KEY (tenant_id, created_by_user_id) REFERENCES tenant_memberships (tenant_id, user_id);
            ALTER TABLE application_signing_requests ADD CONSTRAINT application_signing_requests_origin CHECK (
                (application_id IS NOT NULL AND credential_id IS NOT NULL AND created_by_user_id IS NULL)
                OR (application_id IS NULL AND credential_id IS NULL AND created_by_user_id IS NOT NULL
                    AND external_reference IS NULL AND return_url IS NULL));
            CREATE INDEX application_signing_requests_sent ON application_signing_requests (created_by_user_id, request_id DESC)
                WHERE created_by_user_id IS NOT NULL;
            CREATE TRIGGER application_signing_requests_creator_immutable BEFORE UPDATE ON application_signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('created_by_user_id');

            -- The guard of 000021; only the last backstop changes: an invitation of a person has no application to be active.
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
                RETURN NEW;
            END $$;
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('signing requests are not reversible');
    }
};
