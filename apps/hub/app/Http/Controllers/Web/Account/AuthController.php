<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Account;

use App\Domain\Accounts\AccountInvalid;
use App\Domain\Accounts\AccountService;
use App\Http\Middleware\RequireWebUser;
use App\Http\Middleware\SelectSurface;
use App\Http\Session\PendingInvitation;
use App\Http\Surfaces;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/** Sign-in, registration, e-mail verification and recovery of the web surfaces. */
final readonly class AuthController
{
    public function __construct(private AccountService $accounts, private RateLimiter $limiter) {}

    public function showLogin(Request $request): Response|RedirectResponse
    {
        return $this->signedIn($request) ? redirect($this->home($request), 303) : Inertia::render('auth/login', ['registration' => $this->registration()]);
    }

    public function login(Request $request): Response|RedirectResponse
    {
        $email = $this->text($request, 'email', 254);
        $password = $this->text($request, 'password', 1024);
        $this->limit('login-address|'.self::addressKey($email), config()->integer('signport.login_attempts_per_minute'), 60);
        $this->limit('login-network|'.$this->network($request), 30, 60);
        $user = $this->accounts->login($email, $password);
        if ($user === null) {
            return Inertia::render('auth/login', ['failed' => true, 'registration' => $this->registration()]);
        }
        // A new session id and token: nothing chosen before the sign-in survives it.
        $session = $request->session();
        $session->invalidate();
        $session->regenerateToken();
        $session->put([RequireWebUser::USER => $user['id'], RequireWebUser::GENERATION => $user['generation'], RequireWebUser::SURFACE => SelectSurface::of($request)]);

        return redirect($this->home($request), 303);
    }

    public function logout(Request $request): RedirectResponse
    {
        $surface = SelectSurface::of($request);
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        // A pending invitation does not pass to the next person at this browser. Only the invitation page keeps it, for
        // whoever signs out there to come back with the invited account.
        $response = redirect(RequireWebUser::signInPath($surface), 303);

        return $request->boolean('keepInvitation') ? $response : $response->withCookie(PendingInvitation::forget());
    }

    public function logoutEverywhere(Request $request): RedirectResponse
    {
        $this->accounts->signOutEverywhere(RequireWebUser::profile($request)['id']);

        return $this->logout($request);
    }

    public function showRegister(Request $request): Response|RedirectResponse
    {
        if ($this->signedIn($request)) {
            return redirect($this->home($request), 303);
        }

        return $this->registration() === 'open' ? Inertia::render('auth/register') : Inertia::render('auth/notice', ['kind' => 'closed']);
    }

    public function register(Request $request): Response
    {
        if ($this->registration() !== 'open') {
            return Inertia::render('auth/notice', ['kind' => 'closed']);
        }
        $this->limit('register|'.$this->network($request), config()->integer('signport.registrations_per_hour_per_network'), 3600);
        $password = $this->text($request, 'password', 1024);
        // Registering a pending address again sends its link again, so the same limit per address applies here.
        $this->limit('verify-address|'.self::addressKey($this->text($request, 'email', 254)), config()->integer('signport.account_requests_per_hour_per_address'), 3600);
        if ($password !== $this->text($request, 'password_confirmation', 1024)) {
            return Inertia::render('auth/register', ['errors' => ['password' => 'As senhas não são iguais.']]);
        }
        try {
            $this->accounts->register($this->text($request, 'name', 400), $this->text($request, 'email', 254), $password);
        } catch (AccountInvalid $invalid) {
            return Inertia::render('auth/register', ['errors' => $invalid->errors]);
        }

        // The same page for a new address, a known one and one still waiting for verification.
        return Inertia::render('auth/notice', ['kind' => 'register-sent']);
    }

    /** Opens the link of the e-mail. It spends nothing: a mail scanner that follows the link changes no state. */
    public function showVerify(Request $request): Response
    {
        // The token is in the URL fragment, which the browser never sends: it reaches no access log.
        return Inertia::render('auth/verify', ['token' => '']);
    }

    public function verify(Request $request): Response
    {
        $this->limit('verify|'.$this->network($request), 30, 3600);
        $token = $this->text($request, 'token', 64);
        $this->limit('verify-token|'.hash('sha256', $token), 10, 3600);

        return match ($this->accounts->verifyEmail($token, $this->text($request, 'password', 1024))) {
            AccountService::VERIFIED => Inertia::render('auth/notice', ['kind' => 'verified']),
            AccountService::WRONG_PASSWORD => Inertia::render('auth/verify', ['token' => $token, 'errors' => ['password' => 'Essa não é a senha deste cadastro.']]),
            default => Inertia::render('auth/notice', ['kind' => 'verify-invalid']),
        };
    }

    public function showResend(): Response
    {
        return Inertia::render('auth/resend-verification');
    }

    public function resend(Request $request): Response
    {
        $email = $this->text($request, 'email', 254);
        $this->limit('verify-resend-network|'.$this->network($request), 20, 3600);
        $this->limit('verify-address|'.self::addressKey($email), config()->integer('signport.account_requests_per_hour_per_address'), 3600);
        $this->accounts->resendVerification($email);

        // The same page whatever the address is.
        return Inertia::render('auth/notice', ['kind' => 'resend-sent']);
    }

    public function showForgot(): Response
    {
        return Inertia::render('auth/forgot-password');
    }

    public function forgot(Request $request): Response
    {
        $email = $this->text($request, 'email', 254);
        $this->limit('reset-network|'.$this->network($request), 20, 3600);
        $this->limit('reset-address|'.self::addressKey($email), config()->integer('signport.account_requests_per_hour_per_address'), 3600);
        $this->accounts->requestReset($email);

        return Inertia::render('auth/notice', ['kind' => 'recover-sent']);
    }

    public function showReset(): Response
    {
        return Inertia::render('auth/reset-password', ['token' => '']);
    }

    public function reset(Request $request): Response
    {
        $this->limit('reset-use|'.$this->network($request), 30, 3600);
        $token = $this->text($request, 'token', 64);
        $password = $this->text($request, 'password', 1024);
        if ($password !== $this->text($request, 'password_confirmation', 1024)) {
            return Inertia::render('auth/reset-password', ['token' => $token, 'errors' => ['password' => 'As senhas não são iguais.']]);
        }
        try {
            $ok = $this->accounts->resetPassword($token, $password);
        } catch (AccountInvalid $invalid) {
            return Inertia::render('auth/reset-password', ['token' => $token, 'errors' => $invalid->errors]);
        }

        return $ok ? Inertia::render('auth/notice', ['kind' => 'reset-done']) : Inertia::render('auth/reset-password', ['token' => $token, 'invalid' => true]);
    }

    /** The same key for every spelling that the database treats as one address (case, surrounding space). */
    public static function addressKey(string $email): string
    {
        return hash('sha256', mb_strtolower(trim($email)));
    }

    private function registration(): string
    {
        return config('signport.registration') === 'open' ? 'open' : 'closed';
    }

    private function signedIn(Request $request): bool
    {
        $userId = $request->session()->get(RequireWebUser::USER);
        $generation = $request->session()->get(RequireWebUser::GENERATION);

        return is_string($userId) && is_int($generation) && $request->session()->get(RequireWebUser::SURFACE) === SelectSurface::of($request)
            && $this->accounts->sessionValid($userId, $generation);
    }

    private function home(Request $request): string
    {
        if (SelectSurface::of($request) === 'console') {
            return app(Surfaces::class)->consolePrefix().'/';
        }
        // Someone who came in through a signing link goes back to it: a fixed path built from a validated id.
        $invitation = PendingInvitation::of($request);

        return $invitation === null ? '/' : "/sign/{$invitation['request']}/revisar";
    }

    private function text(Request $request, string $name, int $max): string
    {
        $value = $request->request->all()[$name] ?? null;

        return is_string($value) && strlen($value) <= $max ? $value : '';
    }

    private function network(Request $request): string
    {
        return hash('sha256', (string) $request->ip());
    }

    private function limit(string $key, int $max, int $seconds): void
    {
        if ($this->limiter->tooManyAttempts($key, $max)) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
        $this->limiter->hit($key, $seconds);
    }
}
