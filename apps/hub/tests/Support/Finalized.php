<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Consent\Consents;
use App\Domain\Engine\StartAttempt;
use App\Domain\Finalization\CompletionResult;
use App\Domain\Finalization\Finalizer;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\Signatures\ResultAdmission;
use App\Infrastructure\Engine\MonotonicDeadline;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * The server side of one invited signature up to an admitted result, and the scripted finalization after it. The test
 * that uses it sets `$this->hub`, `$this->engine` (TransportFixture), `$this->p` (Invited), `$this->request`,
 * `$this->signer` and `$this->fake` (FinalizationFake). Fixture only: a scripted `valid` is never an Engine decision.
 */
final class Finalized
{
    /** An attempt that consumed its authorization, with its result admitted. */
    public static function admitted(string $signature = 'sig'): string
    {
        $test = test();
        $test->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
        $attempt = app(StartAttempt::class)->start($test->signer, $test->request, Dispatch::certificate(), [Dispatch::certificate()], Hub::ORIGIN);
        $test->engine->script('POST', '/v1/pdf/preparations', [['status' => 201, 'body' => Dispatch::created($attempt, (string) Str::uuid7())]]);
        Dispatch::dispatcher()->create($test->signer->tenantId, $attempt);
        Issuance::answer($attempt);
        $consents = app(Consents::class);
        $consents->record($test->signer, $attempt, $consents->preview($test->signer, $attempt)->sha256);
        $body = json_decode(app(IssueAuthorization::class)->issue($test->signer->userId, $attempt, null), true, 512, JSON_THROW_ON_ERROR);
        $claims = json_decode((string) base64_decode(strtr(explode('.', $body['jws'])[1], '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR);
        app(ConsumeAuthorization::class)->consume(new ConsumeRequest($body['jws'], $attempt, $claims['certificate_sha256'], $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8));
        app(ResultAdmission::class)->admit($test->signer, $attempt, str_pad($signature, 256, 's'));

        return $attempt;
    }

    /** The artifact the scripted Engine "exported": a file under its directory and the completion that names it. */
    public static function artifact(string $attempt, string $content = "%PDF-1.7\nsynthetic signed artifact\n"): CompletionResult
    {
        $preparation = (string) DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id');
        $sha = hash('sha256', $content);
        $directory = test()->hub->path('engine')."/artifacts/$preparation";
        @mkdir($directory, 0700, true);
        file_put_contents("$directory/$sha.bin", $content);

        return CompletionResult::completed("artifacts/$preparation/$sha.bin", $sha, strlen($content));
    }

    public static function valid(): ValidationRead
    {
        return ValidationRead::decided('valid', true, true, true, ['integrity' => 'passed', 'signature' => 'passed', 'certificate' => 'passed', 'chain' => 'passed', 'revocation' => 'passed', 'policy' => 'passed'], []);
    }

    /** Runs the finalization until it stops, as a worker would, expiring each lease and backoff in between. */
    public static function run(string $attempt, int $times = 12): void
    {
        for ($i = 0; $i < $times; $i++) {
            DB::update("UPDATE signing_finalizations SET next_run_at = clock_timestamp() - interval '1 second', lease_until = CASE WHEN lease_token IS NULL THEN NULL ELSE clock_timestamp() - interval '1 second' END WHERE attempt_id = ? AND state IN ('admitted', 'completed', 'validating')", [$attempt]);
            if (! app(Finalizer::class)->runOne($attempt)) {
                return;
            }
        }
    }

    /** Admitted, completed, validated by the script as `valid`, and published. */
    public static function published(): string
    {
        $attempt = self::admitted();
        test()->fake->script('complete', self::artifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', self::valid());
        self::run($attempt);

        return $attempt;
    }
}
