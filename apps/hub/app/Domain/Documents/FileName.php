<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/**
 * The private name of an uploaded file. It is what the person calls the document, shown to them and nobody else, and
 * it reaches no log, audit row, manifest, authorization or storage path. Whatever the sender wrote, the result is one
 * plain line of at most 200 characters that ends in .pdf: no directory part, no control, line-break, bidirectional or
 * zero-width character, no leading dot, and valid UTF-8 in normalization form C.
 */
final class FileName
{
    public const string FALLBACK = 'documento.pdf';

    private const int MAX = 200;

    public static function clean(#[\SensitiveParameter] string $raw): string
    {
        // Not UTF-8: nothing of it can be trusted, not even a part.
        if (! mb_check_encoding($raw, 'UTF-8')) {
            return self::FALLBACK;
        }
        $name = \Normalizer::normalize($raw, \Normalizer::FORM_C);
        $name = is_string($name) ? $name : '';
        // The last component only: a path sent as a name never names a directory.
        $name = (string) preg_replace('#^.*[/\\\\]#su', '', $name);
        // Controls and format characters (bidi overrides and isolates, zero width, BOM) and the separators of lines.
        $name = (string) preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cs}]/u', '', $name);
        $name = (string) preg_replace('/\s+/u', ' ', $name);
        $name = trim($name, " .\t");
        if ($name === '') {
            return self::FALLBACK;
        }
        $stem = (string) preg_replace('/\.pdf\z/iu', '', $name);
        $stem = rtrim($stem, ' .');
        $stem = mb_substr($stem, 0, self::MAX - 4);
        $stem = rtrim($stem, ' .');

        return $stem === '' ? self::FALLBACK : $stem.'.pdf';
    }

    /** The file name offered for the download of a version: the private name's stem and the version, never a path. */
    public static function download(string $stored, int $versionNumber): string
    {
        $stem = (string) preg_replace('/\.pdf\z/iu', '', $stored);

        return "$stem-v$versionNumber.pdf";
    }
}
