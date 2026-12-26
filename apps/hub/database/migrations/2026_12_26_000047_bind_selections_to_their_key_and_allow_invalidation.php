<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// P3-D5: a selection remembers the key it was issued under, its receipt repeats that kid, and an accepted selection can
// be withdrawn without losing anything. A record from before this migration, or of the laboratory (its key is never
// registered), has no kid. Receipts are never changed or removed: a request keeps one per acceptance, and the partial
// unique index of the selections still allows only one of them to be live.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE selection_authorizations
                ADD COLUMN signing_key_id uuid,
                ADD COLUMN kid text,
                ADD COLUMN revoked_at timestamptz,
                ADD COLUMN revocation_reason text CHECK (revocation_reason ~ '^[a-z_]{1,64}$'),
                ADD CONSTRAINT selection_authorizations_key FOREIGN KEY (signing_key_id, kid)
                    REFERENCES authorization_signing_keys (id, kid),
                ADD CONSTRAINT selection_authorizations_key_whole CHECK ((signing_key_id IS NULL) = (kid IS NULL)),
                ADD CONSTRAINT selection_authorizations_revocation CHECK (
                    (revoked_at IS NULL) = (revocation_reason IS NULL) AND (revoked_at IS NULL OR status = 'revoked'));
            ALTER TABLE selection_receipts
                ADD COLUMN kid text,
                DROP CONSTRAINT selection_receipts_signing_request_id_key;
            CREATE INDEX selection_receipts_request ON selection_receipts (tenant_id, signing_request_id);

            CREATE TRIGGER selection_authorizations_key_immutable BEFORE UPDATE ON selection_authorizations
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('signing_key_id', 'kid');

            -- The kid of a receipt is that of its selection. A missing selection is left to the foreign keys.
            CREATE OR REPLACE FUNCTION selection_receipts_kid() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                bound text;
            BEGIN
                SELECT kid INTO bound FROM public.selection_authorizations WHERE jti = NEW.jti;
                IF NEW.kid IS NOT NULL AND NEW.kid IS DISTINCT FROM bound THEN
                    RAISE EXCEPTION 'a receipt names the kid of its selection' USING ERRCODE = 'check_violation';
                END IF;
                NEW.kid := bound;
                RETURN NEW;
            END $$;
            CREATE TRIGGER selection_receipts_kid BEFORE INSERT ON selection_receipts
                FOR EACH ROW EXECUTE FUNCTION selection_receipts_kid();

            -- The guard of 000045 with one more transition: accepted to revoked, recorded and never under an attempt.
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
                IF OLD.status = 'accepted' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL
                    AND NEW.revocation_reason IS NOT NULL AND NEW.settled_at IS NOT DISTINCT FROM OLD.settled_at THEN
                    IF EXISTS (SELECT 1 FROM public.signing_attempts WHERE tenant_id = OLD.tenant_id
                        AND signing_request_id = OLD.signing_request_id AND status NOT IN ('failed', 'cancelled', 'expired')) THEN
                        RAISE EXCEPTION 'a selection is not withdrawn under an attempt' USING ERRCODE = 'restrict_violation';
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
            SQL);
    }

    /** Reversible only while no selection has a kid or a recorded revocation: neither is discarded by a rollback. */
    public function down(): void
    {
        DB::unprepared('LOCK TABLE selection_authorizations, selection_receipts IN ACCESS EXCLUSIVE MODE');
        if (DB::table('selection_authorizations')->whereNotNull('kid')->orWhereNotNull('revoked_at')->exists()) {
            throw new LogicException('selection keys and revocations are not discarded by a rollback');
        }
        DB::unprepared(<<<'SQL'
            DROP TRIGGER selection_receipts_kid ON selection_receipts;
            DROP FUNCTION selection_receipts_kid();
            DROP TRIGGER selection_authorizations_key_immutable ON selection_authorizations;
            DROP INDEX selection_receipts_request;
            ALTER TABLE selection_receipts DROP COLUMN kid,
                ADD CONSTRAINT selection_receipts_signing_request_id_key UNIQUE (signing_request_id);
            ALTER TABLE selection_authorizations
                DROP CONSTRAINT selection_authorizations_key,
                DROP CONSTRAINT selection_authorizations_key_whole,
                DROP CONSTRAINT selection_authorizations_revocation,
                DROP COLUMN signing_key_id, DROP COLUMN kid, DROP COLUMN revoked_at, DROP COLUMN revocation_reason;
            -- The guard of 000045: a settled selection never changes.
            CREATE OR REPLACE FUNCTION selection_authorizations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'pending' THEN
                        RAISE EXCEPTION 'a selection authorization starts pending' USING ERRCODE = 'check_violation';
                    END IF;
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
            SQL);
    }
};
