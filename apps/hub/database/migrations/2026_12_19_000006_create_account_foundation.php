<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-1 (ADR-0020): self-service accounts on top of the P1.5 identity and tenancy tables, which are extended and not
// duplicated. A registered user is `pending` until the address is verified; the verification, in one transaction,
// activates the user and provisions the one personal workspace (a unique owner makes a second one impossible).
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE users DROP CONSTRAINT users_status_check;
            ALTER TABLE users ADD CONSTRAINT users_status_check CHECK (status IN ('pending', 'active', 'suspended'));
            ALTER TABLE users
                ADD COLUMN email_verified_at timestamptz,
                ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
                -- Raised to end every session of the user; a session keeps the value it was opened with.
                ADD COLUMN session_generation integer NOT NULL DEFAULT 1 CHECK (session_generation >= 1);

            ALTER TABLE tenants
                ADD COLUMN kind text NOT NULL DEFAULT 'organization' CHECK (kind IN ('organization', 'personal')),
                ADD COLUMN owner_user_id uuid UNIQUE REFERENCES users (id),
                ADD CONSTRAINT tenants_personal_has_owner CHECK ((kind = 'personal') = (owner_user_id IS NOT NULL));

            ALTER TABLE tenant_memberships
                ADD COLUMN developer_access boolean NOT NULL DEFAULT false;

            -- One-time proof of control of an address or of a reset. Only the SHA-256 of the token is stored.
            CREATE TABLE account_tokens (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                user_id uuid NOT NULL REFERENCES users (id),
                purpose text NOT NULL CHECK (purpose IN ('email_verification', 'password_reset')),
                token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
                created_at timestamptz NOT NULL DEFAULT now(),
                expires_at timestamptz NOT NULL,
                used_at timestamptz,
                CHECK (expires_at > created_at)
            );
            CREATE INDEX account_tokens_user_purpose ON account_tokens (user_id, purpose) WHERE used_at IS NULL;
            CREATE OR REPLACE FUNCTION account_tokens_keep() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.id IS DISTINCT FROM OLD.id OR NEW.user_id IS DISTINCT FROM OLD.user_id
                    OR NEW.purpose IS DISTINCT FROM OLD.purpose OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
                    OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
                    OR (OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at) THEN
                    RAISE EXCEPTION 'a token is used once and never changed otherwise' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER account_tokens_keep BEFORE UPDATE ON account_tokens
                FOR EACH ROW EXECUTE FUNCTION account_tokens_keep();
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('the account foundation is not reversible');
    }
};
