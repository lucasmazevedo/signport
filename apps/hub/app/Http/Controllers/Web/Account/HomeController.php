<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Account;

use App\Domain\Documents\DocumentLibrary;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Signatures\SentRequests;
use App\Domain\Signatures\SignerAccess;
use App\Http\Controllers\Web\Documents\ActingUser;
use App\Http\Controllers\Web\Documents\DocumentsController;
use App\Http\Middleware\RequireWebUser;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/** The App's start page: the person's most recent documents and real counts. Nothing is shown that does not exist. */
final readonly class HomeController
{
    private const int RECENT = 5;

    public function __construct(private DocumentLibrary $library, private ActingUser $acting, private SignerAccess $signer, private SentRequests $sent) {}

    public function __invoke(Request $request): Response
    {
        try {
            $actor = $this->acting->of($request);
            $recent = array_map(DocumentsController::summary(...), $this->library->list($actor, false, null, null, self::RECENT)->items);
            $counts = $this->library->counts($actor);
        } catch (DomainRefused $refused) {
            // A person without a workspace has no documents yet; the start page says so instead of failing.
            if ($refused->refusal !== Refusal::NotFound) {
                throw $refused;
            }
            $recent = [];
            $counts = ['open' => 0, 'archived' => 0];
        }

        $pending = $this->signer->pendingCount(RequireWebUser::profile($request)['id']);

        return Inertia::render('app/home', [
            'recent' => $recent, 'counts' => $counts, 'pendingSignatures' => $pending, 'limits' => DocumentsController::limits(),
            'signatureCounts' => $this->signatureCounts($request),
        ]);
    }

    /**
     * How many of the person's signatures are in each state, from the same result state the list and the result page
     * use. Only what exists is counted: a person who has none gets zeros, and the page then shows nothing.
     *
     * @return array{pending: int, processing: int, done: int, problem: int}
     */
    private function signatureCounts(Request $request): array
    {
        $states = array_map(static fn ($r): string => $r->resultState, $this->signer->assigned(RequireWebUser::profile($request)['id']));
        try {
            $states = [...$states, ...array_map(static fn ($r): string => $r->resultState, $this->sent->all($this->acting->of($request)))];
        } catch (DomainRefused $refused) {
            // A person who only signs for others has no workspace of their own and has sent nothing.
            if ($refused->refusal !== Refusal::NotFound) {
                throw $refused;
            }
        }
        $in = static fn (array $wanted): int => count(array_filter($states, static fn (string $s): bool => in_array($s, $wanted, true)));

        return [
            'pending' => $in(['awaiting_signature']), 'processing' => $in(['received', 'processing', 'validating', 'reconciliation']),
            'done' => $in(['signed']), 'problem' => $in(['invalid', 'not_confirmed']),
        ];
    }
}
