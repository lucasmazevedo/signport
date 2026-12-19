<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Console;

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\ApplicationInvalid;
use App\Domain\Applications\Applications;
use App\Domain\Applications\ReturnUrls;
use App\Domain\Applications\Scope;
use App\Domain\DomainRefused;
use App\Http\Middleware\RequireDeveloperAccess;
use App\Http\Surfaces;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpKernel\Exception\ConflictHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Throwable;

/** Applications of the signed-in developer's workspace: list, create, view, edit, disable. */
final readonly class ApplicationsController
{
    public function __construct(
        private Applications $applications,
        private ApplicationCredentials $credentials,
        private Surfaces $surfaces,
        private QuickStart $quickStart,
    ) {}

    public function index(Request $request): Response
    {
        return Inertia::render('console/applications/index', ['applications' => $this->applications->list(RequireDeveloperAccess::context($request)->tenantId)]);
    }

    public function create(): Response
    {
        return Inertia::render('console/applications/new', ['maxUrls' => ReturnUrls::MAX]);
    }

    public function store(Request $request): Response|RedirectResponse
    {
        $context = RequireDeveloperAccess::context($request);
        try {
            $id = $this->applications->create($context, $this->text($request, 'name', 400), $this->text($request, 'description', 600), $this->lines($request));
        } catch (ApplicationInvalid $invalid) {
            return Inertia::render('console/applications/new', ['errors' => $invalid->errors, 'maxUrls' => ReturnUrls::MAX]);
        }

        return redirect($this->surfaces->consolePrefix().'/applications/'.$id, 303)->with('status', 'Aplicação criada. Agora gere uma credencial de sandbox.');
    }

    public function show(Request $request, string $application): Response
    {
        return $this->page($request, $application, []);
    }

    public function update(Request $request, string $application): Response|RedirectResponse
    {
        $context = RequireDeveloperAccess::context($request);
        try {
            $this->applications->update($context, $application, $this->text($request, 'name', 400), $this->text($request, 'description', 600), $this->lines($request));
        } catch (ApplicationInvalid $invalid) {
            return $this->page($request, $application, ['errors' => $invalid->errors]);
        } catch (DomainRefused $refused) {
            throw $this->missing($refused);
        }

        return redirect($this->surfaces->consolePrefix().'/applications/'.$application, 303)->with('status', 'Alterações salvas.');
    }

    public function disable(Request $request, string $application): RedirectResponse
    {
        try {
            $this->applications->disable(RequireDeveloperAccess::context($request), $application);
        } catch (DomainRefused $refused) {
            throw $this->missing($refused);
        }

        return redirect($this->surfaces->consolePrefix().'/applications', 303)->with('status', 'Aplicação desativada e credenciais revogadas.');
    }

    /** @param array<string, mixed> $extra */
    private function page(Request $request, string $application, array $extra): Response
    {
        $context = RequireDeveloperAccess::context($request);
        $found = $this->applications->find($context->tenantId, $application) ?? throw new NotFoundHttpException;

        return Inertia::render('console/applications/show', [
            'application' => $found,
            'credentials' => $this->credentials->list($context->tenantId, $application),
            'scopes' => array_map(static fn (Scope $scope): string => $scope->value, Scope::granted()),
            'limits' => ['usableCredentials' => ApplicationCredentials::USABLE_LIMIT, 'maxUrls' => ReturnUrls::MAX],
            'quickStart' => $this->quickStart->examples(),
            ...$extra,
        ]);
    }

    private function missing(DomainRefused $refused): Throwable
    {
        return $refused->refusal->value === 'conflict'
            ? new ConflictHttpException
            : new NotFoundHttpException;
    }

    private function text(Request $request, string $name, int $max): string
    {
        $value = $request->request->all()[$name] ?? null;

        return is_string($value) && strlen($value) <= $max ? $value : '';
    }

    /** @return list<string> */
    private function lines(Request $request): array
    {
        $value = $request->request->all()['return_urls'] ?? '';
        if (! is_string($value) || strlen($value) > 24576) {
            throw new ApplicationInvalid(['return_urls' => 'Lista de endereços inválida.']);
        }

        return preg_split('/\R/', $value) ?: [];
    }
}
