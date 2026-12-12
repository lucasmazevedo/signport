<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE recovery_steps (
                recovery_id uuid NOT NULL,
                step smallint NOT NULL CHECK (step BETWEEN 1 AND 8),
                completed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                details jsonb NOT NULL DEFAULT '{}',
                PRIMARY KEY (recovery_id, step)
            );
            CREATE TRIGGER recovery_steps_keep BEFORE UPDATE OR DELETE ON recovery_steps
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER recovery_steps_no_truncate BEFORE TRUNCATE ON recovery_steps
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            CREATE TABLE sessions (
                id varchar(255) PRIMARY KEY,
                user_id uuid,
                ip_address varchar(45),
                user_agent text,
                payload text NOT NULL,
                last_activity integer NOT NULL
            );
            CREATE INDEX sessions_user_id_index ON sessions (user_id);
            CREATE INDEX sessions_last_activity_index ON sessions (last_activity);
            CREATE TABLE cache (
                key varchar(255) PRIMARY KEY,
                value text NOT NULL,
                expiration integer NOT NULL
            );
            CREATE TABLE cache_locks (
                key varchar(255) PRIMARY KEY,
                owner varchar(255) NOT NULL,
                expiration integer NOT NULL
            );
            SQL);
    }
};
