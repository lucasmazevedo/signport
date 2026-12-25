<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

/**
 * What an application credential may do (MVP-3, product architecture §7). Each route of the public API needs exactly
 * one. None allows consent, starting an attempt, a local authorization, a result or the Engine: those are not API
 * operations at all, so there is nothing a scope could grant.
 */
enum Scope: string
{
    case DocumentsRead = 'documents:read';
    case DocumentsWrite = 'documents:write';
    case RequestsRead = 'requests:read';
    case RequestsWrite = 'requests:write';
    case ArtifactsRead = 'artifacts:read';

    /** @return list<self> every scope this build can grant; later milestones add the rest of the database's list */
    public static function granted(): array
    {
        return self::cases();
    }

    /**
     * @param  list<string>  $names
     * @return list<self>|null null when a name is unknown, repeated or the list is empty
     */
    public static function parse(array $names): ?array
    {
        $scopes = [];
        foreach ($names as $name) {
            $scope = self::tryFrom($name);
            if ($scope === null || in_array($scope, $scopes, true)) {
                return null;
            }
            $scopes[] = $scope;
        }

        return $scopes === [] ? null : $scopes;
    }
}
