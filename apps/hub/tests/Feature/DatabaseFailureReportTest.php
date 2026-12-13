<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\QueryException;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Output\BufferedOutput;

/** AC-24: whatever wraps it, a database exception is reported and printed without any of its text. */
const SYNTHETIC = ['synthetic-session-0123456789', 'synthetic-csrf-token', 'aaaa.bbbb.cccc', 'signer@example.test', '000.000.000-00'];

function syntheticFailure(string $state, mixed $code): QueryException
{
    $driver = new PDOException('ERROR: duplicate key. DETAIL: Failing row contains ('.implode(', ', SYNTHETIC).').');
    $driver->errorInfo = [$state, 7, SYNTHETIC[0]];
    (new ReflectionProperty(Exception::class, 'code'))->setValue($driver, $code);

    return new QueryException('pgsql', 'insert into "synthetic" values (?, ?, ?, ?, ?)', SYNTHETIC, $driver);
}

/** @return array{string, string} what reached the log and what a console would print */
function reported(Throwable $e): array
{
    $file = tempnam(sys_get_temp_dir(), 'signport-log');
    config(['logging.channels.stderr.level' => 'debug', 'logging.channels.stderr.with.stream' => $file]);
    app('log')->forgetChannel('stderr');
    $console = new BufferedOutput;
    app(ExceptionHandler::class)->report($e);
    app(ExceptionHandler::class)->renderForConsole($console, $e);
    $written = (string) file_get_contents($file);
    unlink($file);

    return [$written, $console->fetch()];
}

it('keeps only classes, SQLSTATE and classification of a database failure', function (Closure $wrap): void {
    [$log, $console] = reported($wrap(syntheticFailure('23505', '23505')));

    expect($log)->toContain('database failure', '"sqlstate":"23505"', 'integrity_constraint', 'correlation_id')
        ->and($console)->toContain('database failure', '23505');
    foreach ([...SYNTHETIC, 'insert into', 'Failing row', 'DETAIL'] as $private) {
        expect($log.$console)->not->toContain($private);
    }
})->with([
    'thrown as it is' => [fn (Throwable $e): Throwable => $e],
    'wrapped twice' => [fn (Throwable $e): Throwable => new RuntimeException($e->getMessage(), 0, new LogicException('outer', 0, $e))],
]);

it('copies nothing that is not shaped like a SQLSTATE', function (): void {
    [$log, $console] = reported(syntheticFailure(SYNTHETIC[0], 7));

    expect($log)->toContain('"sqlstate":"unknown"')->and($log.$console)->not->toContain(SYNTHETIC[0]);
});

it('reports every other exception as the framework does', function (): void {
    [$log] = reported(new RuntimeException('an ordinary synthetic failure'));

    expect($log)->toContain('an ordinary synthetic failure');
});

it('neither throws nor writes the exception when the logger fails', function (): void {
    $file = tempnam(sys_get_temp_dir(), 'signport-log');
    $previous = ini_set('error_log', $file);
    app()->instance(LoggerInterface::class, new class extends AbstractLogger
    {
        public function log($level, string|Stringable $message, array $context = []): void
        {
            throw new RuntimeException('the log cannot be written');
        }
    });
    try {
        app(ExceptionHandler::class)->report(syntheticFailure('08006', 7));
    } finally {
        ini_set('error_log', (string) $previous);
    }
    $written = (string) file_get_contents($file);
    unlink($file);

    expect($written)->toContain('a database failure could not be logged');
    foreach (SYNTHETIC as $private) {
        expect($written)->not->toContain($private);
    }
});
