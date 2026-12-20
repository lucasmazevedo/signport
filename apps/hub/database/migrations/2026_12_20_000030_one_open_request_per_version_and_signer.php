<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-4a: a person asks to sign their own version once at a time. Two submissions of the same button, or two tabs, find
// the same open request instead of creating a second one. Only requests marked as the person's own are limited: any other
// creator (the domain service, the public API) may hold several open requests of a version for the same signer. Additive;
// existing rows are not the person's own.
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE signing_requests ADD COLUMN self_requested boolean NOT NULL DEFAULT false;
            CREATE TRIGGER signing_requests_own_immutable BEFORE UPDATE ON signing_requests
                FOR EACH ROW EXECUTE FUNCTION signport_immutable('self_requested');
            CREATE UNIQUE INDEX signing_requests_one_open_own_per_signer
                ON signing_requests (tenant_id, document_version_id, signer_membership_id)
                WHERE status = 'open' AND self_requested;
            SQL);
    }

    public function down(): void
    {
        throw new LogicException('signing requests are not reversible');
    }
};
