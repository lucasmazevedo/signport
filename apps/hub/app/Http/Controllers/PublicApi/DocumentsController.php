<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\PublicApi;

use App\Domain\Documents\IntakeProblem;
use App\Domain\Documents\IntakeRefused;
use App\Domain\PublicApi\ApiDocuments;
use App\Infrastructure\Storage\StorageProblem;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** `/api/v1/documents`: the body is the PDF itself. */
final readonly class DocumentsController
{
    public function __construct(private ApiDocuments $documents) {}

    public function store(Request $request): JsonResponse
    {
        $key = ApiCaller::idempotencyKey($request);
        $label = $request->query('type_label');
        if ($label !== null && (! is_string($label) || ! mb_check_encoding($label, 'UTF-8') || mb_strlen($label) < 1 || mb_strlen($label) > 200)) {
            throw new UnprocessableEntityHttpException('invalid type label');
        }
        $fileName = self::fileName($request);
        [$stream, $sha256] = self::receive($request);

        return $this->intake(fn (): array => $this->documents->create(ApiCaller::identity($request), $key, $stream, $sha256, $label, $fileName));
    }

    public function version(Request $request, string $document): JsonResponse
    {
        $key = ApiCaller::idempotencyKey($request);
        [$stream, $sha256] = self::receive($request);

        return $this->intake(fn (): array => $this->documents->addVersion(ApiCaller::identity($request), $key, $document, $stream, $sha256));
    }

    public function show(Request $request, string $document): JsonResponse
    {
        return ApiCaller::answer($this->documents->find(ApiCaller::identity($request), $document));
    }

    /** @param callable(): array{replayed: bool, body: array<string, mixed>} $operation */
    private function intake(callable $operation): JsonResponse
    {
        try {
            return ApiCaller::created($operation());
        } catch (IntakeRefused $refused) {
            throw $refused->problem === IntakeProblem::TooLarge ? new HttpException(413) : new UnprocessableEntityHttpException('not an acceptable PDF');
        } catch (StorageProblem $problem) {
            report($problem);
            throw new ServiceUnavailableHttpException;
        }
    }

    /**
     * The body, received whole before any transaction: the identity of its content is needed first, and no database
     * lock waits for a slow client. Held in a temporary stream (on disk above 1 MiB), never more than the limit.
     *
     * @return array{resource, string} the rewound stream and the SHA-256 of its bytes
     */
    private static function receive(Request $request): array
    {
        if (strtolower(trim(explode(';', (string) $request->headers->get('Content-Type'))[0])) !== 'application/pdf') {
            throw new UnprocessableEntityHttpException('the body is one application/pdf');
        }
        $limit = config()->integer('signport.max_document_bytes');
        $source = $request->getContent(true);
        $held = fopen('php://temp/maxmemory:1048576', 'w+b') ?: throw new ServiceUnavailableHttpException;
        $hash = hash_init('sha256');
        $size = 0;
        while (! feof($source)) {
            $chunk = fread($source, 65536);
            if ($chunk === false) {
                throw new UnprocessableEntityHttpException('the body could not be read');
            }
            $size += strlen($chunk);
            if ($size > $limit) {
                throw new HttpException(413);
            }
            hash_update($hash, $chunk);
            if (fwrite($held, $chunk) !== strlen($chunk)) {
                throw new ServiceUnavailableHttpException;
            }
        }
        $declared = $request->headers->get('Content-Length');
        if ($size === 0 || ($declared !== null && (int) $declared !== $size)) {
            throw new UnprocessableEntityHttpException('the body is empty or incomplete');
        }
        rewind($held);

        return [$held, hash_final($hash)];
    }

    /** Private metadata, percent-encoded; never returned, logged or audited. */
    private static function fileName(Request $request): string
    {
        $encoded = $request->headers->get('X-File-Name');
        if ($encoded !== null && strlen($encoded) > 765) {
            throw new UnprocessableEntityHttpException('the file name is too long');
        }

        $name = $encoded === null ? '' : rawurldecode($encoded);

        return mb_check_encoding($name, 'UTF-8') ? $name : throw new UnprocessableEntityHttpException('the file name is not UTF-8');
    }
}
