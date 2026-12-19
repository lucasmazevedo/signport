<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Documents;

use App\Domain\Documents\DocumentIntake;
use App\Domain\Documents\IntakeProblem;
use App\Domain\Documents\IntakeRefused;
use App\Domain\Documents\StoredVersion;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Storage\StorageProblem;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Upload of one PDF per request: the body is the file (Content-Type application/pdf), its name travels percent-encoded
 * in X-Nome-Do-Arquivo, and the answer is JSON for the page's own script. The body is never read here: the intake
 * streams it. Failures carry a stable code; the person's words for each are the page's.
 */
final readonly class DocumentUploadController
{
    public const string NAME_HEADER = 'X-Nome-Do-Arquivo';

    public function __construct(private DocumentIntake $intake, private ActingUser $acting, private RateLimiter $limiter) {}

    public function store(Request $request): JsonResponse
    {
        return $this->handle($request, fn ($actor, $stream, $declared): StoredVersion => $this->intake->createDocument($actor, $stream, $this->name($request), $declared));
    }

    public function version(Request $request, string $document): JsonResponse
    {
        return $this->handle($request, fn ($actor, $stream, $declared): StoredVersion => $this->intake->addVersion($actor, $document, $stream, $declared));
    }

    /** @param callable(Actor, resource, ?int): StoredVersion $store */
    private function handle(Request $request, callable $store): JsonResponse
    {
        $actor = $this->acting->of($request);
        if (self::mediaType($request) !== 'application/pdf') {
            return self::failure('unsupported_type', 415);
        }
        $key = 'upload|'.$actor->userId;
        if ($this->limiter->tooManyAttempts($key, config()->integer('signport.uploads_per_minute_per_user'))) {
            return self::failure('rate_limited', 429, ['Retry-After' => (string) max(1, $this->limiter->availableIn($key))]);
        }
        $this->limiter->hit($key, 60);
        $declared = $request->headers->get('Content-Length');
        try {
            $stored = $store($actor, $request->getContent(true), $declared !== null && ctype_digit($declared) ? (int) $declared : null);
        } catch (IntakeRefused $refused) {
            return match ($refused->problem) {
                IntakeProblem::Empty => self::failure('empty', 422),
                IntakeProblem::NotPdf => self::failure('not_pdf', 422),
                IntakeProblem::TooLarge => self::failure('too_large', 413),
                IntakeProblem::Incomplete => self::failure('incomplete', 400),
            };
        } catch (DomainRefused $refused) {
            return match ($refused->refusal) {
                Refusal::Conflict => self::failure('archived', 409),
                Refusal::Forbidden => self::failure('forbidden', 403),
                default => self::failure('not_found', 404),
            };
        } catch (StorageProblem $problem) {
            report($problem);

            return self::failure('storage_unavailable', 503);
        }

        return new JsonResponse(
            ['document_id' => $stored->documentId, 'version' => $stored->version->versionNumber, 'url' => "/documentos/{$stored->documentId}"],
            201,
            ['Cache-Control' => 'no-store'],
        );
    }

    /** The name is private: percent-encoded text in a header, at most 1024 bytes encoded, never logged. */
    private function name(Request $request): string
    {
        $encoded = $request->headers->get(self::NAME_HEADER);

        return $encoded !== null && strlen($encoded) <= 1024 ? rawurldecode($encoded) : '';
    }

    private static function mediaType(Request $request): string
    {
        return strtolower(trim(explode(';', (string) $request->headers->get('Content-Type'))[0]));
    }

    /** @param array<string, string> $headers */
    private static function failure(string $code, int $status, array $headers = []): JsonResponse
    {
        return new JsonResponse(['code' => $code], $status, $headers + ['Cache-Control' => 'no-store']);
    }
}
