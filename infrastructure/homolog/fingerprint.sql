-- SPDX-License-Identifier: AGPL-3.0-or-later
-- SPDX-FileCopyrightText: 2026 Lucas Azevedo
-- One line per sequence, with its value, and per table: name, rows, and a hash of every row. Taken with the writers stopped; equal after a restore.
set timezone = 'UTC';
select 'sequence', schemaname || '.' || sequencename, last_value from pg_sequences order by 2;
select format('select %L, count(*), md5(coalesce(string_agg(t::text, chr(10) order by t::text collate "C"), %L)) from %I.%I t',
              schemaname || '.' || tablename, '', schemaname, tablename)
from pg_tables where schemaname not in ('pg_catalog', 'information_schema') order by schemaname, tablename
\gexec
