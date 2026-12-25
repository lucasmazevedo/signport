<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-5: `signed` is a terminal attempt status, so the cleanup that the domain tables allow for a terminal attempt (the
// encrypted request material of the Engine preparation and the encrypted consent manifest, whose hashes stay) allows it
// too. The functions are those of 2026_12_11_000002 with that one status added; nothing else about them changes.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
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
                        AND EXISTS (SELECT 1 FROM public.signing_attempts WHERE id = OLD.attempt_id AND status IN ('failed', 'cancelled', 'expired', 'signed'))) THEN
                    RAISE EXCEPTION 'request material only leaves through its cleanup function' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;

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
                        AND EXISTS (SELECT 1 FROM public.signing_attempts WHERE id = OLD.attempt_id AND status IN ('failed', 'cancelled', 'expired', 'signed'))) THEN
                    RAISE EXCEPTION 'a manifest only leaves through its cleanup function' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;

            CREATE OR REPLACE FUNCTION signport_cleanup_request_material(attempt uuid) RETURNS void LANGUAGE plpgsql AS $$
            BEGIN
                IF (SELECT status FROM public.signing_attempts WHERE id = attempt FOR SHARE)
                    NOT IN ('failed', 'cancelled', 'expired', 'signed') IS NOT FALSE THEN
                    RAISE EXCEPTION 'request material is kept until the attempt is terminal' USING ERRCODE = 'restrict_violation';
                END IF;
                PERFORM set_config('signport.cleanup', 'request_material', true);
                UPDATE public.engine_preparations SET request_material_enc = NULL WHERE attempt_id = attempt;
                PERFORM set_config('signport.cleanup', '', true);
            END $$;

            CREATE OR REPLACE FUNCTION signport_cleanup_manifest(attempt uuid) RETURNS void LANGUAGE plpgsql AS $$
            BEGIN
                IF (SELECT status FROM public.signing_attempts WHERE id = attempt FOR SHARE)
                    NOT IN ('failed', 'cancelled', 'expired', 'signed') IS NOT FALSE THEN
                    RAISE EXCEPTION 'a manifest is kept until the attempt is terminal' USING ERRCODE = 'restrict_violation';
                END IF;
                PERFORM set_config('signport.cleanup', 'manifest', true);
                UPDATE public.consents SET manifest_enc = NULL WHERE attempt_id = attempt;
                PERFORM set_config('signport.cleanup', '', true);
            END $$;
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('terminal cleanup is not reversible');
    }
};
