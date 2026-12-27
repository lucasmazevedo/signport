<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Signatures;

use App\Domain\Signatures\BrowserSelection;
use App\Http\Middleware\RequireWebUser;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use App\Infrastructure\Engine\CertificateRefused;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/**
 * The browser side of a signing selection (ADR-0022): the page asks for an authorization, hands it to the extension and
 * brings back what the person chose. The page names only its request and the jti; the signer is the session's user and
 * every binding is the Hub's. The certificate is never stored, logged or repeated in an answer.
 */
final readonly class SelectionController
{
    /** Issuances and receipts of one person, each, per minute. */
    private const int PER_MINUTE = 10;

    public function __construct(private BrowserSelection $selection, private RateLimiter $limiter) {}

    public function state(Request $request, string $signing): JsonResponse
    {
        $jti = $this->selection->acceptedJti(RequireWebUser::profile($request)['id'], $signing);

        return self::answer($jti === null ? ['state' => 'clear'] : ['state' => 'accepted', 'jti' => $jti]);
    }

    /** The signer withdraws their own selection, to select again. Repeating it changes nothing. */
    public function withdraw(Request $request, string $signing): JsonResponse
    {
        $user = RequireWebUser::profile($request)['id'];
        $this->count('selection-withdraw|'.$user);
        $body = self::members($request, ['jti']);
        $jti = $body->get('jti');
        $this->selection->withdraw($user, $signing, is_string($jti) ? $jti : throw new UnprocessableEntityHttpException('invalid body'));

        return self::answer(['state' => 'clear']);
    }

    public function authorize(Request $request, string $signing): JsonResponse
    {
        $user = RequireWebUser::profile($request)['id'];
        $this->count('selection-issue|'.$user);

        return self::answer($this->selection->issue($user, $signing));
    }

    public function receive(Request $request, string $signing): JsonResponse
    {
        $user = RequireWebUser::profile($request)['id'];
        $this->count('selection-receipt|'.$user);
        [$jti, $certificate, $chain] = self::material($request);
        try {
            $this->selection->receive($user, $signing, $jti, $certificate, $chain);
        } catch (CertificateRefused $refused) {
            // Fixed words only. An Engine that cannot answer leaves the selection pending.
            throw in_array($refused->reason, ['engine_unavailable', 'invalid_engine_response'], true)
                ? new HttpException(503) : new UnprocessableEntityHttpException('certificate refused');
        }

        return self::answer(['state' => 'accepted']);
    }

    /** Counted first, so that requests sent at once cannot all pass before any of them is counted. */
    private function count(string $key): void
    {
        if ($this->limiter->hit($key, 60) > self::PER_MINUTE) {
            throw new TooManyRequestsHttpException(max(1, $this->limiter->availableIn($key)));
        }
    }

    /** @return array{string, string, array<mixed>} the closed body of a receipt */
    private static function material(Request $request): array
    {
        $body = self::members($request, ['certificateDerB64', 'chainDerB64', 'jti']);
        [$jti, $certificate, $chain] = [$body->get('jti'), $body->get('certificateDerB64'), $body->get('chainDerB64')];

        return is_string($jti) && is_string($certificate) && is_array($chain)
            ? [$jti, $certificate, $chain] : throw new UnprocessableEntityHttpException('invalid body');
    }

    /** @param  list<string>  $expected  the sorted names of a closed JSON object */
    private static function members(Request $request, array $expected): JsonObject
    {
        if (preg_match('#\Aapplication/json\s*(;|\z)#i', (string) $request->headers->get('Content-Type')) !== 1) {
            throw new UnprocessableEntityHttpException('not JSON');
        }
        try {
            // The size of the body is already bounded for every route (signport.max_body_bytes).
            $body = StrictJson::decode((string) $request->getContent(), JsonProfile::generic(config()->integer('signport.max_body_bytes'), 4));
        } catch (StrictJsonException) {
            throw new UnprocessableEntityHttpException('malformed body');
        }
        // members() is a list of [name, value] pairs; duplicated names were already refused by the parser.
        $members = $body instanceof JsonObject ? array_column($body->members(), 0) : [];
        sort($members);

        return $body instanceof JsonObject && $members === $expected ? $body : throw new UnprocessableEntityHttpException('invalid body');
    }

    /** @param  array<string, string>  $body */
    private static function answer(array $body): JsonResponse
    {
        return response()->json($body)->header('Cache-Control', 'no-store')->header('X-Content-Type-Options', 'nosniff');
    }
}
