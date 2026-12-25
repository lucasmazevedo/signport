<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// What an accepted selection bound: the SHA-256 of the leaf the Hub received, computed by the Hub, and nothing else. No
// certificate, title or personal identifier. A selection cannot be accepted without its receipt: the database checks at
// commit, whatever the application answered.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared('LOCK TABLE selection_authorizations IN SHARE ROW EXCLUSIVE MODE');
        if (DB::table('selection_authorizations')->where('status', 'accepted')->exists()) {
            throw new LogicException('an accepted selection without a receipt cannot be completed afterwards');
        }
        DB::unprepared(<<<'SQL'
            ALTER TABLE selection_authorizations ADD CONSTRAINT selection_authorizations_receipt_key
                UNIQUE (tenant_id, signing_request_id, jti);

            CREATE TABLE selection_receipts (
                jti uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                signing_request_id uuid NOT NULL UNIQUE,
                certificate_sha256 text NOT NULL CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
                FOREIGN KEY (tenant_id, signing_request_id, jti)
                    REFERENCES selection_authorizations (tenant_id, signing_request_id, jti),
                FOREIGN KEY (tenant_id, signing_request_id) REFERENCES signing_requests (tenant_id, id)
            );

            CREATE OR REPLACE FUNCTION selection_receipts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                -- A selection that does not exist is left to the foreign keys.
                IF (SELECT status FROM public.selection_authorizations WHERE jti = NEW.jti FOR SHARE) <> 'accepted' THEN
                    RAISE EXCEPTION 'a receipt belongs to an accepted selection' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER selection_receipts_guard BEFORE INSERT ON selection_receipts
                FOR EACH ROW EXECUTE FUNCTION selection_receipts_guard();
            CREATE TRIGGER selection_receipts_keep BEFORE UPDATE OR DELETE ON selection_receipts
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER selection_receipts_no_truncate BEFORE TRUNCATE ON selection_receipts
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            CREATE OR REPLACE FUNCTION selection_authorizations_bound() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM public.selection_receipts WHERE jti = NEW.jti) THEN
                    RAISE EXCEPTION 'an accepted selection has a receipt' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NULL;
            END $$;
            CREATE CONSTRAINT TRIGGER selection_authorizations_bound AFTER UPDATE ON selection_authorizations
                DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.status = 'accepted')
                EXECUTE FUNCTION selection_authorizations_bound();
            SQL);
    }

    /** Reversible only while it holds nothing. */
    public function down(): void
    {
        DB::unprepared('LOCK TABLE selection_authorizations, selection_receipts IN ACCESS EXCLUSIVE MODE');
        if (DB::table('selection_receipts')->exists()) {
            throw new LogicException('selection receipts are not discarded by a rollback');
        }
        DB::unprepared(<<<'SQL'
            DROP TRIGGER selection_authorizations_bound ON selection_authorizations;
            DROP FUNCTION selection_authorizations_bound();
            DROP TABLE selection_receipts;
            DROP FUNCTION selection_receipts_guard();
            ALTER TABLE selection_authorizations DROP CONSTRAINT selection_authorizations_receipt_key;
            SQL);
    }
};
