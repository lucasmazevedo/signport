<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-5: a result is published only strictly before its finalization deadline, read from the database clock. It is checked
// when the artifact is published and again at the end of the publishing transaction (at COMMIT, or earlier when the
// publisher forces it), so a lock wait cannot carry a publication past the window. SQLSTATE SP001 names this refusal alone.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE OR REPLACE FUNCTION signport_finalization_window() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                deadline timestamptz;
            BEGIN
                SELECT finalization_deadline INTO deadline FROM public.signing_finalizations
                    WHERE tenant_id = NEW.tenant_id AND attempt_id = NEW.attempt_id;
                IF deadline IS NULL OR clock_timestamp() >= deadline THEN
                    RAISE EXCEPTION 'the finalization window is closed' USING ERRCODE = 'SP001';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER signed_artifacts_deadline BEFORE UPDATE ON signed_artifacts
                FOR EACH ROW WHEN (OLD.published_at IS NULL AND NEW.published_at IS NOT NULL)
                EXECUTE FUNCTION signport_finalization_window();
            CREATE CONSTRAINT TRIGGER signed_artifacts_deadline_at_end AFTER UPDATE ON signed_artifacts
                DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN (OLD.published_at IS NULL AND NEW.published_at IS NOT NULL)
                EXECUTE FUNCTION signport_finalization_window();
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('the publication window is not reversible');
    }
};
