<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Installation\IdentityUnavailable;
use App\Domain\Installation\Keys\KeyCommandRefused;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use App\Infrastructure\Files\FileProblem;
use Illuminate\Console\Command;
use PDOException;

/**
 * Operator commands report what went wrong without traces, SQL or key material. They resolve their services inside
 * perform(), so that a configuration problem is reported like any other.
 */
abstract class OperatorCommand extends Command
{
    final public function handle(): int
    {
        try {
            return $this->perform();
        } catch (KeyCommandRefused|KeyringUnavailable|IdentityUnavailable|FileProblem $problem) {
            $this->error($problem->getMessage());
        } catch (PDOException) {
            $this->error('the database step failed; run signport:keys:reconcile once the database is available');
        }

        return self::FAILURE;
    }

    abstract protected function perform(): int;

    /** Irreversible commands need the operator's word: at the prompt, or --force where there is none. */
    protected function confirmed(string $question, bool $forced): bool
    {
        return $forced || $this->confirm($question);
    }
}
