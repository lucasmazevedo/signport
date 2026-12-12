<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

final readonly class StageGate
{
    /**
     * Capabilities this build declares complete. A stage adds an entry only together with the code that provides
     * it. A7a and A6b make issuance, replay and StartAttempt usable outside isolated tests; A6a declares issuance
     * together with consumption and revocation, which opens those two.
     *
     * @var list<StageDependency>
     */
    private const array BUILD_COMPLETED = [
        StageDependency::ObservationAndIncidentGating, StageDependency::RestoreEnforcement, StageDependency::Issuance,
    ];

    /** @param list<StageDependency> $completed */
    public function __construct(private array $completed) {}

    public static function ofThisBuild(): self
    {
        return new self(self::BUILD_COMPLETED);
    }

    /** @return list<StageDependency> */
    public static function requirements(AuthorizationAction $action): array
    {
        $base = [StageDependency::ObservationAndIncidentGating, StageDependency::RestoreEnforcement];

        return match ($action) {
            AuthorizationAction::Issue, AuthorizationAction::Replay, AuthorizationAction::StartAttempt => $base,
            AuthorizationAction::Consume, AuthorizationAction::Revoke => [...$base, StageDependency::Issuance],
        };
    }

    public function satisfies(AuthorizationAction $action): bool
    {
        foreach (self::requirements($action) as $needed) {
            if (! in_array($needed, $this->completed, true)) {
                return false;
            }
        }

        return true;
    }
}
