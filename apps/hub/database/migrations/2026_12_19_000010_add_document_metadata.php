<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

// MVP-2 (ADR-0020): what a person sees of a document. The private file name, the creator, the creation time and the
// archive time live on `documents`, apart from the controlled type label that the consent manifest uses. Additive:
// nothing merged is edited, the immutability triggers of `document_versions` stay as they are, and a stored version is
// still never replaced. Archiving hides a document; nothing is physically deleted (MD-10).
return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE documents
                ADD COLUMN file_name text NOT NULL DEFAULT 'documento.pdf',
                ADD COLUMN created_by_user_id uuid REFERENCES users (id),
                ADD COLUMN created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                ADD COLUMN archived_at timestamptz;
            -- The default keeps every earlier writer of this table working (fixtures and tests insert a document row
            -- directly); the intake always names the file, and creator and time are what the service records.

            -- Private text: no control, line-break, bidirectional or zero-width characters, whatever the writer was.
            ALTER TABLE documents ADD CONSTRAINT documents_file_name_check CHECK (
                char_length(file_name) BETWEEN 1 AND 255
                AND file_name !~ '[[:cntrl:]]'
                AND file_name !~ '[\u200B-\u200F\u2028-\u202E\u2066-\u2069\uFEFF]');
            ALTER TABLE documents ADD CONSTRAINT documents_archived_after_creation CHECK (archived_at IS NULL OR archived_at >= created_at);

            -- Who made a document, when and under which name never change. Archiving is the one later change, and it
            -- is made once: there is no way back in this build.
            DROP TRIGGER documents_immutable ON documents;
            CREATE TRIGGER documents_immutable BEFORE UPDATE ON documents
                FOR EACH ROW EXECUTE FUNCTION signport_immutable(
                    'id', 'tenant_id', 'type_label_id', 'display_label', 'file_name', 'created_by_user_id', 'created_at');
            CREATE TRIGGER documents_archive_once BEFORE UPDATE ON documents
                FOR EACH ROW EXECUTE FUNCTION signport_set_once('archived_at');
            CREATE TRIGGER documents_keep BEFORE DELETE ON documents
                FOR EACH ROW EXECUTE FUNCTION signport_refuse();
            CREATE TRIGGER documents_no_truncate BEFORE TRUNCATE ON documents
                FOR EACH STATEMENT EXECUTE FUNCTION signport_refuse();

            -- An archived document takes no new version. The writer already holds the document row; FOR SHARE makes the
            -- database refuse it too when a writer forgets, and orders it against a concurrent archive.
            CREATE OR REPLACE FUNCTION document_versions_archived_guard() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.documents WHERE tenant_id = NEW.tenant_id AND id = NEW.document_id
                    AND archived_at IS NOT NULL FOR SHARE) THEN
                    RAISE EXCEPTION 'an archived document takes no new version' USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER document_versions_archived_guard BEFORE INSERT ON document_versions
                FOR EACH ROW EXECUTE FUNCTION document_versions_archived_guard();

            -- Cursor pagination over the identifier (UUIDv7, so creation order) for each state of a tenant.
            CREATE INDEX documents_active_listing ON documents (tenant_id, id DESC) WHERE archived_at IS NULL;
            CREATE INDEX documents_archived_listing ON documents (tenant_id, id DESC) WHERE archived_at IS NOT NULL;
            SQL);
    }

    /** Recorded documents are not rewritten: discard the whole database instead. */
    public function down(): void
    {
        throw new LogicException('the document metadata is not reversible');
    }
};
