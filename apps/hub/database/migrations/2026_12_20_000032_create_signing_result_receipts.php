<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-4a: the receipt of one raw signature that passed admission. It is not a signature of the document: the Engine has
// not completed or validated anything (MVP-5). One per attempt, never changed, only for an attempt that is `signing`.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE signing_results (
                attempt_id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                authorization_id uuid NOT NULL,
                restore_epoch integer NOT NULL,
                signature bytea NOT NULL CHECK (octet_length(signature) BETWEEN 256 AND 512),
                signature_sha256 char(64) NOT NULL CHECK (signature_sha256 ~ '^[0-9a-f]{64}$'),
                received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                FOREIGN KEY (tenant_id, attempt_id, restore_epoch) REFERENCES signing_attempts (tenant_id, id, restore_epoch),
                FOREIGN KEY (tenant_id, authorization_id) REFERENCES local_authorizations (tenant_id, id)
            );
            CREATE OR REPLACE FUNCTION signing_results_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM public.signing_attempts a
                    JOIN public.local_authorizations l ON l.tenant_id = a.tenant_id AND l.attempt_id = a.id
                    WHERE a.id = NEW.attempt_id AND a.tenant_id = NEW.tenant_id AND a.status = 'signing' AND NOT a.integrity_hold
                        AND l.id = NEW.authorization_id AND l.status = 'consumed') THEN
                    RAISE EXCEPTION 'a result is received only for a consumed authorization of a signing attempt'
                        USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signing_results_guard BEFORE INSERT ON signing_results
                FOR EACH ROW EXECUTE FUNCTION signing_results_guard();
            CREATE TRIGGER signing_results_keep BEFORE UPDATE OR DELETE ON signing_results
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER signing_results_no_truncate BEFORE TRUNCATE ON signing_results
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('signing results are not reversible');
    }
};
