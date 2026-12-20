<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-4a: a person asks to sign the same version once at a time. Two submissions of the same button, or two tabs, find
// the same open request instead of creating a second one. Additive; no row of an existing database is touched.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE UNIQUE INDEX signing_requests_one_open_per_signer
                ON signing_requests (tenant_id, document_version_id, signer_membership_id)
                WHERE status = 'open';
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('signing requests are not reversible');
    }
};
