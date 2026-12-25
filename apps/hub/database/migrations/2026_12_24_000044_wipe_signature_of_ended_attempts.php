<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-5: a `failed`, `cancelled` or `expired` attempt never changes again, so nothing will ever repeat its completion:
// the sealed signature leaves in the very transaction that ends it, whoever ends it. A held attempt
// (`reconciliation_required`) is not ended and keeps it. The digest, the authorization and the times stay as evidence.
// The wipe of a recorded artifact is unchanged.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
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
                        WHERE f.tenant_id = OLD.tenant_id AND f.attempt_id = OLD.attempt_id AND f.artifact_sha256 IS NOT NULL)
                    AND NOT EXISTS (SELECT 1 FROM public.signing_attempts a
                        WHERE a.tenant_id = OLD.tenant_id AND a.id = OLD.attempt_id AND a.status IN ('failed', 'cancelled', 'expired')) THEN
                    RAISE EXCEPTION 'a received signature is kept until its artifact is recorded or its attempt has ended'
                        USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;

            CREATE OR REPLACE FUNCTION signing_attempts_wipe_signature() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                UPDATE public.signing_results SET signature_enc = NULL, wiped_at = clock_timestamp()
                    WHERE tenant_id = NEW.tenant_id AND attempt_id = NEW.id AND signature_enc IS NOT NULL;
                RETURN NULL;
            END $$;
            CREATE TRIGGER signing_attempts_wipe_signature AFTER UPDATE OF status ON signing_attempts
                FOR EACH ROW WHEN (NEW.status IN ('failed', 'cancelled', 'expired') AND OLD.status IS DISTINCT FROM NEW.status)
                EXECUTE FUNCTION signing_attempts_wipe_signature();

            -- Attempts that ended before this migration. The trigger above already holds back concurrent ends.
            UPDATE public.signing_results r SET signature_enc = NULL, wiped_at = clock_timestamp()
                FROM public.signing_attempts a
                WHERE a.tenant_id = r.tenant_id AND a.id = r.attempt_id AND a.status IN ('failed', 'cancelled', 'expired')
                    AND r.signature_enc IS NOT NULL;
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('a wiped signature does not come back');
    }
};
