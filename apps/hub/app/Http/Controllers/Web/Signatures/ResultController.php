<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Signatures;

use App\Domain\DomainRefused;
use App\Domain\Finalization\ResultRef;
use App\Domain\Finalization\ResultState;
use App\Domain\Finalization\SignedResult;
use App\Domain\Finalization\SignedResults;
use App\Domain\Refusal;
use App\Http\Controllers\Web\Documents\ActingUser;
use App\Http\Controllers\Web\Documents\DocumentFileController;
use App\Http\Middleware\RequireWebUser;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpFoundation\Response as HttpResponse;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/**
 * The result of a signing request for the person who may see it: the assigned signer, or a member of the library that
 * owns the request. Everything read here is a read: the status endpoint changes nothing and starts nothing, so a
 * refresh, a retry or a second tab can never sign twice. A request that is not the person's is "not found".
 */
final readonly class ResultController
{
    /** Previews and downloads of one person share this many requests a minute. */
    private const int FILE_READS_PER_MINUTE = 30;

    public function __construct(private SignedResults $results, private ActingUser $acting, private RateLimiter $limiter) {}

    public function show(Request $request, string $signing): Response
    {
        $ref = $this->ref($request, $signing);

        return Inertia::render('app/signatures/result', ['result' => self::shape($this->results->view($ref)) + ['party' => $ref->party], 'errors' => (object) []]);
    }

    /** The state alone, for the page that waits for it: a read, never cached, never an action. */
    public function state(Request $request, string $signing): JsonResponse
    {
        $result = $this->results->view($this->ref($request, $signing));

        return response()->json(['state' => $result->state, 'moving' => ResultState::moving($result->state), 'signedAvailable' => $result->signedAvailable])
            ->header('Cache-Control', 'no-store')->header('X-Content-Type-Options', 'nosniff');
    }

    public function file(Request $request, string $signing): HttpResponse
    {
        // Counted first and by the signed-in user alone: nothing else in the request chooses the counter.
        $key = 'signed-file|'.RequireWebUser::profile($request)['id'];
        if ($this->limiter->hit($key, 60) > self::FILE_READS_PER_MINUTE) {
            throw new TooManyRequestsHttpException(max(1, $this->limiter->availableIn($key)));
        }
        $query = $request->query->all();
        $preview = array_key_exists('preview', $query);
        if ($preview && $query['preview'] !== '1') {
            throw new HttpException(422);
        }

        return DocumentFileController::response($this->results->content($this->ref($request, $signing), phase: $preview ? 'preview' : 'download'));
    }

    private function ref(Request $request, string $signing): ResultRef
    {
        $userId = RequireWebUser::profile($request)['id'];
        try {
            return $this->results->forSigner($userId, $signing);
        } catch (DomainRefused $refused) {
            if ($refused->refusal !== Refusal::NotFound) {
                throw $refused;
            }
        }

        // Not the signer: a library member of the owning tenant, or nobody. A signer-only person has no library.
        return $this->results->forLibrary($this->acting->of($request), $signing);
    }

    /** @return array<string, mixed> */
    public static function shape(SignedResult $r): array
    {
        return [
            'id' => $r->requestId, 'documentId' => $r->documentId, 'name' => $r->fileName, 'version' => $r->versionNumber, 'purpose' => $r->purpose, 'state' => $r->state,
            'expiresAt' => $r->expiresAt, 'signedAvailable' => $r->signedAvailable, 'signedSize' => $r->signedSize, 'publishedAt' => $r->publishedAt,
            'validation' => $r->validation, 'timeline' => $r->timeline, 'environment' => $r->environment(), 'moving' => ResultState::moving($r->state),
        ];
    }
}
