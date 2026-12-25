<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// ADR-0022 §8-10: the Hub's own record of a selection authorization, under its own jti, apart from the signing
// authorizations so that consumption can never resolve one. It binds one request, its signer and its immutable version.
// No certificate, receipt or token is stored. Issuing, superseding and accepting are later actions.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            -- Only so that the signer of a request can be copied through a composite key (plan §8.1).
            ALTER TABLE signing_requests ADD CONSTRAINT signing_requests_signer_key UNIQUE (tenant_id, id, signer_membership_id);

            CREATE TABLE selection_authorizations (
                jti uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                signing_request_id uuid NOT NULL,
                signer_membership_id uuid NOT NULL,
                document_version_id uuid NOT NULL,
                instance_id uuid NOT NULL,
                origin text NOT NULL CHECK (char_length(origin) <= 255 AND origin ~ '^https://[a-z0-9.-]+(:[0-9]{1,5})?$'),
                restore_epoch integer NOT NULL CHECK (restore_epoch >= 0),
                issued_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL,
                status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'superseded', 'revoked')),
                settled_at timestamptz,
                FOREIGN KEY (tenant_id, signing_request_id, document_version_id)
                    REFERENCES signing_requests (tenant_id, id, document_version_id),
                FOREIGN KEY (tenant_id, signing_request_id, signer_membership_id)
                    REFERENCES signing_requests (tenant_id, id, signer_membership_id),
                CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '180 seconds'),
                CHECK ((status = 'pending') = (settled_at IS NULL))
            );
            CREATE UNIQUE INDEX selection_authorizations_one_live ON selection_authorizations (signing_request_id)
                WHERE status IN ('pending', 'accepted');

            CREATE OR REPLACE FUNCTION selection_authorizations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'pending' THEN
                        RAISE EXCEPTION 'a selection authorization starts pending' USING ERRCODE = 'check_violation';
                    END IF;
                    -- A request that does not exist is left to the foreign keys.
                    IF (SELECT status FROM public.signing_requests WHERE id = NEW.signing_request_id FOR SHARE) <> 'open' THEN
                        RAISE EXCEPTION 'a selection belongs to an open request' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM public.installation WHERE instance_id = NEW.instance_id
                        AND issuer_origin = NEW.origin AND restore_epoch = NEW.restore_epoch AND service_state = 'serving' FOR SHARE) THEN
                        RAISE EXCEPTION 'a selection is bound to the current installation' USING ERRCODE = 'check_violation';
                    END IF;
                    IF NEW.expires_at <= clock_timestamp() OR NEW.issued_at > clock_timestamp() THEN
                        RAISE EXCEPTION 'a selection is issued now' USING ERRCODE = 'check_violation';
                    END IF;
                    RETURN NEW;
                END IF;
                IF OLD.status <> 'pending' THEN
                    RAISE EXCEPTION 'a settled selection never changes' USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.status = 'accepted' THEN
                    -- A backstop for what the acceptance must check under its own locks (ADR-0022 §8 and §10).
                    IF (SELECT status FROM public.signing_requests WHERE id = OLD.signing_request_id FOR SHARE)
                        IS DISTINCT FROM 'open'
                        OR NOT EXISTS (SELECT 1 FROM public.installation WHERE restore_epoch = OLD.restore_epoch
                            AND instance_id = OLD.instance_id AND issuer_origin = OLD.origin AND service_state = 'serving' FOR SHARE)
                    THEN
                        RAISE EXCEPTION 'this selection can no longer be accepted' USING ERRCODE = 'check_violation';
                    END IF;
                END IF;
                IF NEW.status = 'accepted' AND (clock_timestamp() < OLD.issued_at
                    OR clock_timestamp() >= OLD.expires_at + interval '30 seconds') THEN
                    RAISE EXCEPTION 'outside the selection receipt window' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER selection_authorizations_guard BEFORE INSERT OR UPDATE ON selection_authorizations
                FOR EACH ROW EXECUTE FUNCTION selection_authorizations_guard();
            CREATE TRIGGER selection_authorizations_immutable BEFORE UPDATE ON selection_authorizations
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('jti', 'tenant_id', 'signing_request_id',
                    'signer_membership_id', 'document_version_id', 'instance_id', 'origin', 'restore_epoch', 'issued_at', 'expires_at');
            CREATE TRIGGER selection_authorizations_keep BEFORE DELETE ON selection_authorizations
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER selection_authorizations_no_truncate BEFORE TRUNCATE ON selection_authorizations
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    /** Reversible only while it holds nothing: a record of an issuance is never discarded by a rollback. */
    public function down(): void
    {
        DB::unprepared('LOCK TABLE selection_authorizations IN ACCESS EXCLUSIVE MODE');
        if (DB::table('selection_authorizations')->exists()) {
            throw new LogicException('selection records are not discarded by a rollback');
        }
        DB::unprepared(<<<'SQL'
            DROP TABLE selection_authorizations;
            DROP FUNCTION selection_authorizations_guard();
            ALTER TABLE signing_requests DROP CONSTRAINT signing_requests_signer_key;
            SQL);
    }
};
