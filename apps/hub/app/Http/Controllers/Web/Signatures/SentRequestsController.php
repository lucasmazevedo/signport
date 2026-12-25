<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Signatures;

use App\Domain\Accounts\AccountInvalid;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Signatures\OutgoingRequest;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SentRequests;
use App\Http\Controllers\Web\Documents\ActingUser;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/** "Solicitar assinatura" and the requests the person sent. The tenant is the signed-in person's own workspace. */
final readonly class SentRequestsController
{
    public function __construct(
        private SentRequests $sent,
        private DocumentLibrary $library,
        private ActingUser $acting,
        private RateLimiter $limiter,
    ) {}

    public function create(Request $request, string $document, int $number): Response
    {
        return $this->form($request, $document, $number, []);
    }

    public function store(Request $request, string $document, int $number): Response|RedirectResponse
    {
        $actor = $this->acting->of($request);
        $this->limit('invite|'.$actor->userId);
        $email = $request->input('email');
        $days = $request->input('days');
        $purpose = $request->input('purpose');
        try {
            $id = $this->sent->invite($actor, $document, $number, is_string($email) ? $email : '',
                (is_string($purpose) ? Purpose::tryFrom($purpose) : null) ?? Purpose::DocumentSignature, is_numeric($days) ? (int) $days : 0);
        } catch (AccountInvalid $invalid) {
            return $this->form($request, $document, $number, $invalid->errors);
        }

        return redirect("/assinaturas/enviadas/$id", 303)->with('status', 'Convite criado. O e-mail será enviado em instantes.');
    }

    public function show(Request $request, string $signing): Response
    {
        return Inertia::render('app/signatures/sent', ['request' => self::row($this->sent->find($this->acting->of($request), $signing))]);
    }

    public function resend(Request $request, string $signing): RedirectResponse
    {
        $actor = $this->acting->of($request);
        $this->limit('invite|'.$actor->userId);

        return $this->change($signing, fn () => $this->sent->resend($actor, $signing), 'Novo e-mail a caminho. O link anterior deixa de funcionar quando ele for enviado.');
    }

    public function cancel(Request $request, string $signing): RedirectResponse
    {
        $actor = $this->acting->of($request);

        return $this->change($signing, fn () => $this->sent->cancel($actor, $signing), 'Solicitação cancelada.');
    }

    /** @param  callable(): void  $change */
    private function change(string $signing, callable $change, string $done): RedirectResponse
    {
        try {
            $change();
        } catch (DomainRefused $refused) {
            if ($refused->refusal !== Refusal::Conflict) {
                throw $refused;
            }
            $done = 'A solicitação não permite mais essa ação. A situação exibida é a atual.';
        }

        return redirect("/assinaturas/enviadas/$signing", 303)->with('status', $done);
    }

    /** @param  array<string, string>  $errors */
    private function form(Request $request, string $document, int $number, array $errors): Response
    {
        $detail = $this->library->find($this->acting->of($request), $document);
        if (! in_array($number, array_map(static fn ($v): int => $v->number, $detail->versions), true)) {
            throw new NotFoundHttpException;
        }
        $email = $request->input('email');

        return Inertia::render('app/signatures/invite', [
            'document' => ['id' => $detail->document->id, 'name' => $detail->document->fileName, 'archived' => $detail->document->archivedAt !== null],
            'version' => $number,
            'purposes' => array_map(static fn (Purpose $p): array => ['code' => $p->value, 'label' => $p->label()], Purpose::cases()),
            'days' => SentRequests::LIFETIME_DAYS,
            'email' => is_string($email) && mb_check_encoding($email, 'UTF-8') ? mb_substr($email, 0, 254) : '',
            'errors' => (object) $errors,
        ]);
    }

    private function limit(string $key): void
    {
        if ($this->limiter->tooManyAttempts($key, 30)) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
        $this->limiter->hit($key, 3600);
    }

    /** @return array<string, mixed> */
    public static function row(OutgoingRequest $r): array
    {
        return ['id' => $r->id, 'name' => $r->fileName, 'version' => $r->versionNumber, 'purpose' => $r->purpose, 'status' => $r->status,
            'signerEmail' => $r->signerEmail, 'createdAt' => $r->createdAt, 'expiresAt' => $r->expiresAt, 'resultState' => $r->resultState];
    }
}
