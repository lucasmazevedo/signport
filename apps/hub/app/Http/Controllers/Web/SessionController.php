<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web;

use App\Domain\Tenancy\Accounts;
use App\Http\Controllers\Web\Account\AuthController;
use App\Http\Middleware\RequireSession;
use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** Password login and logout of the signer's browser session. */
final readonly class SessionController
{
    public function __construct(private Accounts $accounts, private RateLimiter $limiter) {}

    public function show(Request $request): View
    {
        return view('login', ['token' => $request->session()->token(), 'failed' => false]);
    }

    public function store(Request $request): View
    {
        $email = $this->field($request, 'email', 254);
        $password = $this->field($request, 'password', 4096);
        $key = 'login|'.hash('sha256', strtolower($email).'|'.$request->ip());
        if ($this->limiter->tooManyAttempts($key, config()->integer('signport.login_attempts_per_minute'))) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
        $this->limiter->hit($key);
        // The same per-address budget as the App's sign-in, so this form is not a second way to guess one password.
        $address = 'login-address|'.AuthController::addressKey($email);
        if ($this->limiter->tooManyAttempts($address, config()->integer('signport.login_attempts_per_minute'))) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($address));
        }
        $this->limiter->hit($address);
        $user = $this->accounts->authenticate($email, $password);
        if ($user === null) {
            return view('login', ['token' => $request->session()->token(), 'failed' => true]);
        }
        // A new session id and token: nothing chosen before the login survives it.
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        $request->session()->put([RequireSession::USER => $user['id'], RequireSession::GENERATION => $user['generation']]);

        return view('message', ['title' => 'Sessão iniciada', 'token' => $request->session()->token(), 'logout' => true]);
    }

    public function destroy(Request $request): View
    {
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return view('message', ['title' => 'Sessão encerrada', 'token' => $request->session()->token(), 'logout' => false]);
    }

    private function field(Request $request, string $name, int $max): string
    {
        $value = $request->request->all()[$name] ?? null;

        return is_string($value) && $value !== '' && strlen($value) <= $max
            ? $value : throw new UnprocessableEntityHttpException('missing field');
    }
}
