<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// The staging mode of ADR-0026 as the environment of an installation and of its keys.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE installation DROP CONSTRAINT installation_environment_check;
            ALTER TABLE installation ADD CONSTRAINT installation_environment_check
                CHECK (environment IN ('development', 'testing', 'prealpha', 'staging'));
            ALTER TABLE authorization_signing_keys DROP CONSTRAINT authorization_signing_keys_environment_check;
            ALTER TABLE authorization_signing_keys ADD CONSTRAINT authorization_signing_keys_environment_check
                CHECK (environment IN ('development', 'testing', 'prealpha', 'staging'));
            SQL);
    }

    /** Refused by the database while a staging installation exists. */
    public function down(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE installation DROP CONSTRAINT installation_environment_check;
            ALTER TABLE installation ADD CONSTRAINT installation_environment_check
                CHECK (environment IN ('development', 'testing', 'prealpha'));
            ALTER TABLE authorization_signing_keys DROP CONSTRAINT authorization_signing_keys_environment_check;
            ALTER TABLE authorization_signing_keys ADD CONSTRAINT authorization_signing_keys_environment_check
                CHECK (environment IN ('development', 'testing', 'prealpha'));
            SQL);
    }
};
