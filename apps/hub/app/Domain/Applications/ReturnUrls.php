<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

/** The exact return addresses of an application. Whatever a person types is checked here, once, and stored as given. */
final class ReturnUrls
{
    public const int MAX = 10;

    /**
     * @param  list<string>  $lines
     * @return list<string> trimmed, free of blanks and duplicates
     *
     * @throws ApplicationInvalid
     */
    public static function normalize(array $lines): array
    {
        $urls = [];
        foreach ($lines as $line) {
            $url = trim($line);
            if ($url === '') {
                continue;
            }
            if (! self::valid($url)) {
                throw new ApplicationInvalid(['return_urls' => 'Use endereços https completos, sem usuário, senha ou fragmento (#).']);
            }
            $urls[$url] = true;
        }
        if (count($urls) > self::MAX) {
            throw new ApplicationInvalid(['return_urls' => 'Cadastre no máximo '.self::MAX.' endereços de retorno.']);
        }

        return array_map(strval(...), array_keys($urls));
    }

    public static function valid(string $url): bool
    {
        if (strlen($url) > 2048 || preg_match('#\Ahttps://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?([/?][^\#\s\x00-\x1f\x7f]*)?\z#', $url, $found) !== 1) {
            return false;
        }
        $port = isset($found[2]) && $found[2] !== '' ? (int) substr($found[2], 1) : 443;

        return $port >= 1 && $port <= 65535;
    }
}
