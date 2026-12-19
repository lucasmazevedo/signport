<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-1 (ADR-0020, MD-07): a transactional outbox in PostgreSQL. An event is written in the transaction of the change
// that causes it; a worker claims it with a lease, so that a dead worker only delays it. A payload names ids, never
// a token, a password or a message body.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE outbox_events (
                id uuid PRIMARY KEY DEFAULT uuidv7(),
                kind text NOT NULL CHECK (kind ~ '^[a-z_.]{1,64}$'),
                -- One logical event is enqueued once, whatever retries the caller makes.
                dedupe_key text NOT NULL UNIQUE CHECK (char_length(dedupe_key) BETWEEN 1 AND 128),
                payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object' AND octet_length(payload::text) <= 2048),
                status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
                attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                available_at timestamptz NOT NULL DEFAULT now(),
                locked_until timestamptz,
                last_error text CHECK (last_error ~ '^[A-Za-z0-9_.]{1,64}$'),
                created_at timestamptz NOT NULL DEFAULT now(),
                sent_at timestamptz
            );
            CREATE INDEX outbox_events_due ON outbox_events (available_at) WHERE status = 'pending';
            CREATE OR REPLACE FUNCTION outbox_events_keep() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.id IS DISTINCT FROM OLD.id OR NEW.kind IS DISTINCT FROM OLD.kind
                    OR NEW.dedupe_key IS DISTINCT FROM OLD.dedupe_key OR NEW.payload IS DISTINCT FROM OLD.payload
                    OR (OLD.status <> 'pending' AND NEW.status IS DISTINCT FROM OLD.status) THEN
                    RAISE EXCEPTION 'an outbox event keeps its identity and a final state' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER outbox_events_keep BEFORE UPDATE ON outbox_events
                FOR EACH ROW EXECUTE FUNCTION outbox_events_keep();
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('the outbox is not reversible');
    }
};
