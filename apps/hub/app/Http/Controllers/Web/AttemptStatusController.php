<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web;

use App\Domain\LocalAuthorization\AttemptSigner;
use App\Domain\Signatures\AttemptStatus;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\RequireSession;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;

/** The signer's status page of one attempt (plan §15.4, D-A10): a page, not an API contract. */
final readonly class AttemptStatusController
{
    public function __construct(private AttemptStatus $statuses, private AttemptSigner $signers) {}

    public function show(Request $request, string $attempt): View
    {
        $userId = RequireSession::userId($request);
        // The tenant is the attempt's, found only for its bound signer.
        $actor = new Actor($this->signers->of($userId, $attempt)[0], $userId);

        return view('attempt-status', [...$this->statuses->of($actor, $attempt), 'token' => $request->session()->token()]);
    }
}
