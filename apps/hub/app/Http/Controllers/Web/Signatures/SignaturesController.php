<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Signatures;

use App\Domain\Accounts\Workspaces;
use App\Domain\DomainRefused;
use App\Domain\Installation\OperatingMode;
use App\Domain\Refusal;
use App\Domain\Signatures\AssignedRequest;
use App\Domain\Signatures\BrowserSelection;
use App\Domain\Signatures\OwnSigning;
use App\Domain\Signatures\SentRequests;
use App\Domain\Signatures\SignerAccess;
use App\Http\Controllers\Web\Documents\ActingUser;
use App\Http\Controllers\Web\Documents\DocumentFileController;
use App\Http\Middleware\RequireWebUser;
use App\Infrastructure\Storage\StorageProblem;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpFoundation\Response as HttpResponse;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * The signatures of the signed-in person (MVP-4a): the requests bound to them, one request, the bytes of the exact
 * version bound to it, the invitations they sent, and the two things a person can do about it from here: ask to sign a version of their own
 * document, and withdraw. The user is always the server's record of the session. A request that is not the person's
 * is "not found", the answer of a request that does not exist.
 *
 * Signing itself (certificate, consent, authorization) is a later step of this milestone and of the browser bridge: no
 * page here simulates it.
 */
final readonly class SignaturesController
{
    public function __construct(
        private SignerAccess $signer,
        private OwnSigning $own,
        private ActingUser $acting,
        private SentRequests $sent,
        private Workspaces $workspaces,
    ) {}

    public function index(Request $request): Response
    {
        $userId = RequireWebUser::profile($request)['id'];
        $assigned = $this->signer->assigned($userId);
        $pending = array_values(array_filter($assigned, static fn (AssignedRequest $r): bool => $r->status === 'open'));
        $history = array_values(array_filter($assigned, static fn (AssignedRequest $r): bool => $r->status !== 'open'));

        return Inertia::render('app/signatures/index', [
            'pending' => array_map(self::row(...), $pending),
            'history' => array_map(self::row(...), $history),
            // A person who only signs for others has no workspace of their own and has sent nothing.
            'sent' => $this->workspaces->personalOf($userId) === null
                ? [] : array_map(SentRequestsController::row(...), $this->sent->all($this->acting->of($request))),
        ]);
    }

    public function show(Request $request, string $signing, Repository $configuration, OperatingMode $operatingMode): Response
    {
        $user = RequireWebUser::profile($request)['id'];

        return Inertia::render('app/signatures/show', [
            'request' => self::row($this->signer->find($user, $signing)),
            'timeline' => $this->signer->timeline($user, $signing),
            'selectionOpen' => BrowserSelection::isOpen($configuration, $operatingMode),
            'errors' => (object) [],
        ]);
    }

    public function preview(Request $request, string $signing): HttpResponse
    {
        return $this->deliver($request, $signing, 'preview');
    }

    private function deliver(Request $request, string $signing, string $kind): HttpResponse
    {
        try {
            return DocumentFileController::response($this->signer->content(RequireWebUser::profile($request)['id'], $signing, $kind));
        } catch (StorageProblem $problem) {
            report($problem);
            throw new HttpException(503);
        }
    }

    public function download(Request $request, string $signing): HttpResponse
    {
        return $this->deliver($request, $signing, 'download');
    }

    public function cancel(Request $request, string $signing): RedirectResponse
    {
        $user = RequireWebUser::profile($request)['id'];
        try {
            $this->signer->cancel($user, $signing);
        } catch (DomainRefused $refused) {
            if ($refused->refusal !== Refusal::Conflict) {
                throw $refused;
            }

            // Not open any more (closed, or cancelled by someone else): say only that, and let the page show its state.
            return redirect("/assinaturas/$signing", 303)->with('status', 'Esta solicitação já não estava aberta. A situação exibida é a atual.');
        }

        return redirect("/assinaturas/$signing", 303)->with('status', 'Solicitação cancelada.');
    }

    /** "Assinar este documento": a request for the exact version on screen, once. */
    public function store(Request $request, string $document, int $number): RedirectResponse
    {
        $id = $this->own->start($this->acting->of($request), $document, $number);

        return redirect("/assinaturas/$id", 303);
    }

    /** @return array<string, mixed> */
    private static function row(AssignedRequest $r): array
    {
        return [
            'id' => $r->id, 'name' => $r->fileName, 'version' => $r->versionNumber, 'sizeBytes' => $r->sizeBytes,
            'purpose' => $r->purpose, 'status' => $r->status, 'own' => $r->ownDocument, 'versionAt' => $r->versionAt,
            'expiresAt' => $r->expiresAt, 'attempt' => $r->attempt, 'attemptId' => $r->attemptId,
            'resultReceived' => $r->resultReceived, 'returnUrl' => $r->returnUrl, 'resultState' => $r->resultState,
        ];
    }
}
