<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Account;

use App\Domain\Accounts\AccountInvalid;
use App\Domain\Accounts\AccountService;
use App\Http\Middleware\RequireWebUser;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

final readonly class SettingsController
{
    public function __construct(private AccountService $accounts, private RateLimiter $limiter) {}

    public function show(): Response
    {
        return Inertia::render('app/settings');
    }

    public function profile(Request $request): Response|RedirectResponse
    {
        try {
            $this->accounts->updateProfile(RequireWebUser::profile($request)['id'], $this->text($request, 'name', 400));
        } catch (AccountInvalid $invalid) {
            return Inertia::render('app/settings', ['errors' => $invalid->errors]);
        }

        return redirect('/configuracoes', 303)->with('status', 'Alterações salvas.');
    }

    public function password(Request $request): Response|RedirectResponse
    {
        $userId = RequireWebUser::profile($request)['id'];
        // Each attempt costs two Argon2id runs and is a guess at the current password, so it is bounded per account.
        $key = 'password-change|'.$userId;
        if ($this->limiter->tooManyAttempts($key, 5)) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
        $this->limiter->hit($key, 60);
        $new = $this->text($request, 'password', 1024);
        if ($new !== $this->text($request, 'password_confirmation', 1024)) {
            return Inertia::render('app/settings', ['errors' => ['password' => 'As senhas não são iguais.']]);
        }
        try {
            $generation = $this->accounts->changePassword($userId, $this->text($request, 'current_password', 1024), $new);
        } catch (AccountInvalid $invalid) {
            return Inertia::render('app/settings', ['errors' => $invalid->errors]);
        }
        if ($generation === null) {
            return Inertia::render('app/settings', ['errors' => ['current_password' => 'A senha atual está incorreta.']]);
        }
        // Every other session ended with the change; this one continues with the new generation and a new id.
        $request->session()->migrate(true);
        $request->session()->put(RequireWebUser::GENERATION, $generation);

        return redirect('/configuracoes', 303)->with('status', 'Senha alterada.');
    }

    private function text(Request $request, string $name, int $max): string
    {
        $value = $request->request->all()[$name] ?? null;

        return is_string($value) && strlen($value) <= $max ? $value : '';
    }
}
