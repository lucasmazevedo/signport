<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\DomainRefused;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRefused;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\RevokeAuthorization;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\DB;

// Consumptions and revocations in their own process and database session.
// usage: consume-child.php loop
//        consume-child.php once <json task>
// A task may name faults by checkpoint: {"point": "pause"|"abort"|"lost"}. In a loop the child waits on the shared
// side of the advisory lock `barrier` before it starts, so that every contender starts together.
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();

$faults = new class implements Checkpoints
{
    /** @var array<string, string> */
    public array $at = [];

    public function reached(string $point): void
    {
        match ($this->at[$point] ?? null) {
            'pause' => $this->pause($point),
            // What a lost reply looks like to the client.
            'lost' => throw new PDOException('the connection was lost'),
            'abort' => throw new RuntimeException('injected failure'),
            default => null,
        };
    }

    private function pause(string $point): void
    {
        fwrite(STDOUT, "reached $point\n");
        fgets(STDIN);
    }
};
$app->instance(Checkpoints::class, $faults);

$run = function (array $task) use ($app, $faults): string {
    $faults->at = $task['faults'] ?? [];
    try {
        if (isset($task['revoke'])) {
            [$user, $authorization, $key] = $task['revoke'];

            return 'ok '.base64_encode($app->make(RevokeAuthorization::class)->revoke($user, $authorization, 'user_cancelled', $key));
        }
        $body = $task['body'];
        $request = new ConsumeRequest($body['authorization'], $body['attempt_id'], $body['certificate_sha256'],
            $body['signed_attributes_digest_b64']);

        return 'ok '.base64_encode($app->make(ConsumeAuthorization::class)->consume($request, new MonotonicDeadline($task['seconds'] ?? 8)));
    } catch (ConsumeRefused $refused) {
        return "refused {$refused->refusal->value} {$refused->reason}";
    } catch (DomainRefused $refused) {
        return "refused {$refused->refusal->value}";
    } catch (Throwable $failure) {
        return 'error '.$failure::class;
    }
};

if ($argv[1] === 'once') {
    fwrite(STDOUT, $run(json_decode($argv[2], true, 512, JSON_THROW_ON_ERROR))."\n");
    exit(0);
}
DB::select('SELECT 1');
fwrite(STDOUT, "ready\n");
while (($line = fgets(STDIN)) !== false) {
    $task = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
    DB::select('SELECT pg_advisory_lock_shared(?)', [$task['barrier']]);
    DB::select('SELECT pg_advisory_unlock_shared(?)', [$task['barrier']]);
    usleep($task['delay'] ?? 0);
    fwrite(STDOUT, $run($task)."\n");
}
