<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web;

use App\Domain\Consent\Consents;
use App\Domain\Documents\Documents;
use App\Domain\LocalAuthorization\AttemptSigner;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\RequireSession;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/**
 * The consent view (plan §18.1, AC-39): the bound signer reads the exact immutable PDF of the attempt and accepts
 * the manifest built from persisted rows. A label alone is never presented as document review.
 */
final readonly class ConsentController
{
    public function __construct(private Consents $consents, private Documents $documents, private AttemptSigner $signers) {}

    public function show(Request $request, string $attempt): View
    {
        $actor = $this->actor($request, $attempt);
        $data = ['attempt' => $attempt, 'request' => $this->signingRequest($request, $attempt), 'token' => $request->session()->token()];
        if ($this->consents->status($actor, $attempt) === 'awaiting_signature') {
            return view('consent-recorded', $data);
        }
        $manifest = $this->consents->preview($actor, $attempt);

        return view('consent', [...$data, 'sha256' => $manifest->sha256,
            'manifest' => json_decode($manifest->canonical, true, 8, JSON_THROW_ON_ERROR)]);
    }

    public function document(Request $request, string $attempt): Response
    {
        [$version, $bytes] = $this->documents->forAttempt($this->actor($request, $attempt), $attempt);

        return new Response($bytes, 200, [
            'Content-Type' => 'application/pdf',
            'Content-Disposition' => "inline; filename=\"documento-v{$version->versionNumber}.pdf\"",
        ]);
    }

    public function store(Request $request, string $attempt): View
    {
        $shown = $request->request->all()['manifest_sha256'] ?? null;
        if (! is_string($shown) || preg_match('/\A[0-9a-f]{64}\z/', $shown) !== 1) {
            throw new UnprocessableEntityHttpException('missing manifest hash');
        }
        $this->consents->record($this->actor($request, $attempt), $attempt, $shown);

        return view('consent-recorded', ['attempt' => $attempt, 'request' => $this->signingRequest($request, $attempt),
            'token' => $request->session()->token()]);
    }

    public function withdraw(Request $request, string $attempt): View
    {
        $this->consents->withdraw($this->actor($request, $attempt), $attempt);

        return view('message', ['title' => 'Consentimento retirado', 'token' => $request->session()->token(), 'logout' => true]);
    }

    private function signingRequest(Request $request, string $attempt): string
    {
        return $this->signers->of(RequireSession::userId($request), $attempt)[2];
    }

    /** The tenant is the attempt's, found only for its bound signer. */
    private function actor(Request $request, string $attempt): Actor
    {
        $userId = RequireSession::userId($request);

        return new Actor($this->signers->of($userId, $attempt)[0], $userId);
    }
}
