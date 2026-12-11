<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// Installation identity and signing keys (plan §8.3). The triggers refuse what no command may ever do, so a
// mistake in application code or a manual statement cannot rewrite an identity or revive a key.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE installation (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                singleton boolean NOT NULL DEFAULT true UNIQUE CHECK (singleton),
                instance_id uuid NOT NULL,
                issuer_origin text NOT NULL,
                display_name text NOT NULL,
                source_code_url text NOT NULL,
                environment text NOT NULL CHECK (environment IN ('development', 'testing', 'prealpha')),
                service_state text NOT NULL CHECK (service_state IN ('serving', 'recovering')),
                restore_epoch integer NOT NULL DEFAULT 0 CHECK (restore_epoch >= 0),
                recovery_id uuid,
                key_generation bigint NOT NULL DEFAULT 0 CHECK (key_generation >= 0),
                integrity_generation bigint NOT NULL DEFAULT 0 CHECK (integrity_generation >= 0),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                CHECK (service_state <> 'recovering' OR recovery_id IS NOT NULL)
            );

            CREATE OR REPLACE FUNCTION installation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP <> 'UPDATE' THEN
                    RAISE EXCEPTION 'the installation row is never removed';
                END IF;
                IF NEW.id <> OLD.id OR NEW.instance_id <> OLD.instance_id OR NEW.environment <> OLD.environment OR NEW.created_at <> OLD.created_at THEN
                    RAISE EXCEPTION 'the installation identity is immutable';
                END IF;
                IF NEW.restore_epoch < OLD.restore_epoch OR NEW.key_generation < OLD.key_generation
                    OR NEW.integrity_generation < OLD.integrity_generation THEN
                    RAISE EXCEPTION 'installation counters only increase';
                END IF;
                IF NEW.recovery_id IS DISTINCT FROM OLD.recovery_id
                    AND (NEW.recovery_id IS NULL OR NEW.service_state <> 'recovering' OR NEW.restore_epoch <= OLD.restore_epoch) THEN
                    RAISE EXCEPTION 'recovery_id changes only when a recovery begins';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER installation_guard BEFORE UPDATE OR DELETE ON installation
                FOR EACH ROW EXECUTE FUNCTION installation_guard();
            CREATE TRIGGER installation_no_truncate BEFORE TRUNCATE ON installation
                FOR EACH STATEMENT EXECUTE FUNCTION installation_guard();

            CREATE TABLE authorization_signing_keys (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                kid text NOT NULL UNIQUE CHECK (kid ~ '^[A-Za-z0-9._-]{1,64}$'),
                jwk_thumbprint text NOT NULL UNIQUE CHECK (jwk_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
                public_jwk jsonb NOT NULL CHECK ((
                    public_jwk - ARRAY['kty', 'crv', 'x', 'y', 'kid', 'use', 'alg'] = '{}'::jsonb
                    AND public_jwk ->> 'kid' = kid AND public_jwk ->> 'kty' = 'EC' AND public_jwk ->> 'crv' = 'P-256'
                    AND (public_jwk ->> 'x') IS NOT NULL AND (public_jwk ->> 'y') IS NOT NULL
                ) IS TRUE),
                status text NOT NULL CHECK (status IN ('pending', 'active', 'verify_only', 'retired', 'revoked')),
                environment text NOT NULL CHECK (environment IN ('development', 'testing', 'prealpha')),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                activated_at timestamptz,
                verify_until timestamptz,
                retired_at timestamptz,
                revoked_at timestamptz,
                revocation_reason text CHECK (revocation_reason ~ '^[a-z_]{1,64}$'),
                UNIQUE (id, kid),
                CHECK (status NOT IN ('active', 'verify_only', 'retired') OR activated_at IS NOT NULL),
                CHECK (status NOT IN ('verify_only', 'retired') OR verify_until IS NOT NULL),
                CHECK ((status = 'retired') = (retired_at IS NOT NULL)),
                CHECK ((status = 'revoked') = (revoked_at IS NOT NULL AND revocation_reason IS NOT NULL))
            );
            CREATE UNIQUE INDEX authorization_signing_keys_one_active ON authorization_signing_keys ((true)) WHERE status = 'active';

            CREATE OR REPLACE FUNCTION authorization_signing_keys_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'INSERT' THEN
                    IF NEW.status <> 'pending' THEN
                        RAISE EXCEPTION 'a signing key starts pending';
                    END IF;
                    RETURN NEW;
                END IF;
                IF TG_OP <> 'UPDATE' THEN
                    RAISE EXCEPTION 'signing keys are never removed';
                END IF;
                IF NEW.id <> OLD.id OR NEW.kid <> OLD.kid OR NEW.jwk_thumbprint <> OLD.jwk_thumbprint
                    OR NEW.public_jwk <> OLD.public_jwk OR NEW.environment <> OLD.environment OR NEW.created_at <> OLD.created_at THEN
                    RAISE EXCEPTION 'a signing key is never rebound';
                END IF;
                IF (OLD.status, NEW.status) NOT IN (
                    ('pending', 'active'), ('pending', 'revoked'), ('active', 'verify_only'), ('active', 'revoked'),
                    ('verify_only', 'retired'), ('verify_only', 'revoked')
                ) THEN
                    RAISE EXCEPTION 'forbidden signing key transition % to %', OLD.status, NEW.status;
                END IF;
                IF OLD.verify_until IS NOT NULL AND NEW.verify_until IS DISTINCT FROM OLD.verify_until THEN
                    RAISE EXCEPTION 'verify_until is never extended';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER authorization_signing_keys_guard BEFORE INSERT OR UPDATE OR DELETE ON authorization_signing_keys
                FOR EACH ROW EXECUTE FUNCTION authorization_signing_keys_guard();
            CREATE TRIGGER authorization_signing_keys_no_truncate BEFORE TRUNCATE ON authorization_signing_keys
                FOR EACH STATEMENT EXECUTE FUNCTION authorization_signing_keys_guard();
            SQL);
    }

    /** Dropping an identity is not a migration step: discard the whole database instead. */
    public function down(): void
    {
        throw new LogicException('the installation tables are not reversible');
    }
};
