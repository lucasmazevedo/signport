<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Sign;

use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Signatures\SignerAccess;
use App\Http\Middleware\RequireWebUser;
use App\Http\Session\PendingInvitation;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Inertia\Inertia;
use Symfony\Component\HttpFoundation\Response as HttpResponse;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/**
 * The hosted invitation: exchange the token for its hash, show what may be shown, accept. Signing in is the App's own;
 * accepting is not consenting, and consenting is not authorizing a signature.
 */
final readonly class InvitationController
{
    public function __construct(
        private HostedInvitation $invitations,
        private SignerAccess $signer,
        private RequireWebUser $users,
        private RateLimiter $limiter,
    ) {}

    /** Gives the entry page a session and its CSRF token, from the same origin. */
    public function session(): Response
    {
        return new Response('', 204);
    }

    public function exchange(Request $request, string $signingRequest): Response
    {
        $this->limit('invitation-exchange|'.hash('sha256', (string) $request->ip()), 60);
        $token = $request->input('token');
        $hash = hash('sha256', is_string($token) && preg_match('/\A[A-Za-z0-9_-]{43}\z/', $token) === 1 ? $token : '');

        // Kept whatever it is: the review page says whether it still works, and an unknown one opens nothing.
        return (new Response('', 204))->withCookie(PendingInvitation::keep($signingRequest, $hash));
    }

    public function review(Request $request, string $signingRequest): HttpResponse
    {
        $user = $this->users->current($request);
        $pending = PendingInvitation::of($request);
        $invitation = ['state' => 'missing', 'forYou' => false, 'purpose' => null, 'expiresAt' => null];
        if ($pending !== null && $pending['request'] === $signingRequest) {
            $invitation = $user === null
                ? ['state' => $this->invitations->state($signingRequest, $pending['hash'])] + $invitation
                : $this->invitations->preview($user['id'], $signingRequest, $pending['hash']);
        }
        // Already accepted by this person: the link is spent, the request is theirs.
        if ($user !== null && $invitation['state'] !== HostedInvitation::USABLE && $this->isAssigned($user['id'], $signingRequest)) {
            return redirect("/assinaturas/$signingRequest", 303)->withCookie(PendingInvitation::forget());
        }

        return Inertia::render('sign/review', [
            'requestId' => $signingRequest,
            'invitation' => $invitation,
            'account' => $user === null ? null : ['email' => $user['email']],
            'registration' => config('signport.registration') === 'open',
        ])->toResponse($request);
    }

    public function accept(Request $request, string $signingRequest): RedirectResponse
    {
        $userId = RequireWebUser::profile($request)['id'];
        $this->limit('invitation-accept|'.$userId, 30);
        $pending = PendingInvitation::of($request);
        try {
            if ($pending === null || $pending['request'] !== $signingRequest) {
                throw DomainRefused::notFound();
            }
            $this->invitations->claim($userId, $signingRequest, $pending['hash']);
        } catch (DomainRefused $refused) {
            if ($refused->refusal === Refusal::Unavailable) {
                throw $refused;
            }

            // One answer for every cause; the page then shows the state the link is in.
            return redirect("/sign/$signingRequest/revisar", 303)->with('status', 'Não foi possível aceitar este convite.');
        }

        return redirect("/assinaturas/$signingRequest", 303)->with('status', 'Convite aceito. Revise o documento abaixo.')
            ->withCookie(PendingInvitation::forget());
    }

    private function isAssigned(string $userId, string $requestId): bool
    {
        try {
            $this->signer->find($userId, $requestId);

            return true;
        } catch (DomainRefused $refused) {
            return $refused->refusal === Refusal::NotFound ? false : throw $refused;
        }
    }

    private function limit(string $key, int $perHour): void
    {
        if ($this->limiter->tooManyAttempts($key, $perHour)) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
        $this->limiter->hit($key, 3600);
    }
}
