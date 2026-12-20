<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Console;

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\ApplicationInvalid;
use App\Domain\Applications\DeveloperAccess;
use App\Domain\Applications\IssuedCredential;
use App\Domain\Applications\Scope;
use App\Domain\DomainRefused;
use App\Http\Middleware\RequireDeveloperAccess;
use App\Http\Surfaces;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * Credentials of an application. Creation and rotation answer with JSON, not with an Inertia page: the secret is shown
 * once, so it must not travel in page props, which the browser keeps in its history and restores on "back". The page
 * script holds it in memory only, and the next navigation drops it. Revocation is an ordinary redirect.
 */
final readonly class CredentialsController
{
    public function __construct(private ApplicationCredentials $credentials, private Surfaces $surfaces, private DeveloperAccess $access) {}

    public function store(Request $request, string $application): JsonResponse
    {
        $input = $this->input($request);
        $names = $input['scopes'] ?? [];
        $days = $input['expires_in_days'] ?? null;
        try {
            $scopes = is_array($names) && array_filter($names, is_string(...)) === $names ? Scope::parse(array_values($names)) : null;
            $issued = $this->credentials->create(
                RequireDeveloperAccess::context($request), $application, is_string($input['label'] ?? null) ? $input['label'] : '',
                $scopes ?? throw new ApplicationInvalid(['scopes' => 'Escolha ao menos uma permissão da lista.']), self::days($days),
            );
        } catch (ApplicationInvalid $invalid) {
            return $this->invalid($invalid);
        } catch (DomainRefused) {
            throw new NotFoundHttpException;
        }

        return $this->issued($issued);
    }

    public function rotate(Request $request, string $application, string $credential): JsonResponse
    {
        $input = $this->input($request);
        try {
            $issued = $this->credentials->rotate(RequireDeveloperAccess::context($request), $application, $credential, self::days($input['expires_in_days'] ?? null));
        } catch (ApplicationInvalid $invalid) {
            return $this->invalid($invalid);
        } catch (DomainRefused $refused) {
            return $refused->refusal->value === 'conflict'
                ? new JsonResponse(['errors' => ['credentials' => 'Esta credencial não pode mais ser rotacionada.']], 409)
                : throw new NotFoundHttpException;
        }

        return $this->issued($issued);
    }

    public function revoke(Request $request, string $application, string $credential): RedirectResponse
    {
        try {
            $this->credentials->revoke(RequireDeveloperAccess::context($request), $application, $credential);
        } catch (DomainRefused) {
            throw new NotFoundHttpException;
        }

        // A suspended workspace has no application pages: back to the start, which lists what is left to revoke.
        $context = RequireDeveloperAccess::context($request);
        $page = $this->access->contextOf($context->userId) === null ? '/' : '/applications/'.$application;

        return redirect($this->surfaces->consolePrefix().$page, 303)->with('status', 'Credencial revogada. Ela deixou de funcionar agora.');
    }

    private function issued(IssuedCredential $issued): JsonResponse
    {
        // Never cached, never stored by the browser or a proxy.
        return new JsonResponse(['credential' => $issued->credential, 'token' => $issued->reveal()], 201, ['Cache-Control' => 'no-store, private']);
    }

    private function invalid(ApplicationInvalid $invalid): JsonResponse
    {
        return new JsonResponse(['errors' => $invalid->errors], 422);
    }

    /** @return array<string, mixed> */
    private function input(Request $request): array
    {
        $all = $request->isJson() ? $request->json()->all() : $request->request->all();

        return array_filter($all, is_string(...), ARRAY_FILTER_USE_KEY);
    }

    private static function days(mixed $value): ?int
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (is_string($value) && preg_match('/\A[0-9]{1,3}\z/', $value) === 1) {
            return (int) $value;
        }

        return is_int($value) ? $value : throw new ApplicationInvalid(['expires_in_days' => 'Escolha uma validade da lista.']);
    }
}
