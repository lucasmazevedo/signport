<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Exceptions;

use App\Http\Middleware\CorrelationId;
use Illuminate\Foundation\Exceptions\Handler;
use PDOException;
use Throwable;

/**
 * Database exceptions never reach the log or the console as they are (plan §18.2.1, AC-24): their messages carry the
 * SQL with its bound values, and the server's diagnostics carry whole rows. Only the classes, the SQLSTATE, a coarse
 * classification and the correlation id are written; the original goes to no other reporter.
 */
final class SanitizedExceptionHandler extends Handler
{
    protected function reportThrowable(Throwable $e): void
    {
        $database = self::databaseFailure($e);
        if ($database === null) {
            parent::reportThrowable($e);

            return;
        }
        $this->reportedExceptionMap[$e] = true;
        try {
            $this->newLogger()->error('database failure', [
                ...self::describe($e, $database),
                'correlation_id' => CorrelationId::of($this->container->make('request')),
            ]);
        } catch (Throwable) {
            // The framework would rethrow the original here, message and all.
            error_log('signport: a database failure could not be logged');
        }
    }

    public function renderForConsole($output, Throwable $e): void
    {
        $database = self::databaseFailure($e);
        if ($database === null) {
            parent::renderForConsole($output, $e);

            return;
        }
        $failure = self::describe($e, $database);
        $output->writeln("database failure: {$failure['classification']}, SQLSTATE {$failure['sqlstate']}, {$failure['database_exception']}");
    }

    /** The database exception that is, or is wrapped by, this one. */
    private static function databaseFailure(Throwable $e): ?PDOException
    {
        for ($current = $e; $current !== null; $current = $current->getPrevious()) {
            if ($current instanceof PDOException) {
                return $current;
            }
        }

        return null;
    }

    /** @return array{exception: class-string, database_exception: class-string, sqlstate: string, classification: string} */
    private static function describe(Throwable $e, PDOException $database): array
    {
        // A connection failure has no errorInfo and reports the driver's number as its code; only the shape of a
        // SQLSTATE is ever copied.
        $state = $database->errorInfo[0] ?? $database->getCode();
        $sqlstate = is_string($state) && preg_match('/\A[0-9A-Z]{5}\z/', $state) === 1 ? $state : 'unknown';

        return [
            'exception' => $e::class,
            'database_exception' => $database::class,
            'sqlstate' => $sqlstate,
            'classification' => match (substr($sqlstate, 0, 2)) {
                '08' => 'connection',
                '23' => 'integrity_constraint',
                '40' => 'transaction_rollback',
                '42' => 'schema_or_privilege',
                '53', '55', '57' => 'resource_or_lock',
                default => 'database',
            },
        ];
    }
}
