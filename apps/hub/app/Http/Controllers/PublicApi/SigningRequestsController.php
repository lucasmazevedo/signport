<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\PublicApi;

use App\Domain\PublicApi\ApiResults;
use App\Domain\PublicApi\SigningRequests;
use App\Http\Controllers\Web\Documents\DocumentFileController;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** `/api/v1/signing-requests`. Bodies are strict JSON accepted by the published schema. */
final readonly class SigningRequestsController
{
    private const int MAX_BODY = 65536;

    public function __construct(private SigningRequests $requests, private SchemaValidator $schemas, private ApiResults $results) {}

    public function store(Request $request): JsonResponse
    {
        $key = ApiCaller::idempotencyKey($request);
        if (preg_match('#\Aapplication/json\s*(;|\z)#i', (string) $request->headers->get('Content-Type')) !== 1) {
            throw new UnprocessableEntityHttpException('not JSON');
        }
        try {
            $body = StrictJson::decode((string) $request->getContent(), JsonProfile::generic(self::MAX_BODY));
        } catch (StrictJsonException) {
            throw new UnprocessableEntityHttpException('malformed body');
        }
        if (! $body instanceof JsonObject || ! $this->schemas->accepts('hub/public-api.schema.json#/$defs/CreateSigningRequest', $body)) {
            throw new UnprocessableEntityHttpException('invalid body');
        }
        $input = [];
        foreach ($body->members() as [$name, $value]) {
            $input[$name] = $value;
        }

        /** @var array{document_version_id: string, signer_email: string, purpose_code: string, policy: string, external_reference?: string|null, expires_in_seconds?: int, return_url?: string|null} $input */
        return ApiCaller::created($this->requests->create(ApiCaller::identity($request), $key, $input));
    }

    public function show(Request $request, string $signingRequest): JsonResponse
    {
        return ApiCaller::answer($this->requests->find(ApiCaller::identity($request), $signingRequest));
    }

    public function cancel(Request $request, string $signingRequest): JsonResponse
    {
        return ApiCaller::answer($this->requests->cancel(ApiCaller::identity($request), $signingRequest));
    }

    public function signingUrl(Request $request, string $signingRequest): JsonResponse
    {
        return ApiCaller::answer($this->requests->issueUrl(ApiCaller::identity($request), $signingRequest), 201);
    }

    public function result(Request $request, string $signingRequest): JsonResponse
    {
        return ApiCaller::answer($this->results->result(ApiCaller::identity($request), $signingRequest));
    }

    public function validation(Request $request, string $signingRequest): JsonResponse
    {
        return ApiCaller::answer($this->results->validation(ApiCaller::identity($request), $signingRequest));
    }

    public function signedDocument(Request $request, string $signingRequest): Response
    {
        $content = $this->results->content(ApiCaller::identity($request), $signingRequest);

        $response = DocumentFileController::response($content);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}
