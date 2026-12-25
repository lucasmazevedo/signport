<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\Applications;
use App\Domain\Applications\Scope;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\VersionContent;
use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\ResultRef;
use App\Domain\Finalization\SignedResults;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\PublicApi\SigningRequests;
use App\Domain\Refusal;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\AuthoritySuspension;
use Illuminate\Cache\RateLimiter;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Tests\Support\Developers;
use Tests\Support\Dispatch;
use Tests\Support\FinalizationFake;
use Tests\Support\Finalized;
use Tests\Support\Hub;
use Tests\Support\Postgres;
use Tests\Support\Schemas;
use Tests\Support\TransportFixture;

/**
 * MVP-5 part B: the result, the signed file and the validation summary over the public API. The published file is a
 * scripted fixture: what is proved is ownership, scope, shape and headers, never that an Engine said `valid`.
 */
beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    config()->set('signport.development_notice', true);
    config()->set('signport.deployment', 'self_hosted');
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->engine = TransportFixture::fresh();
    Dispatch::point($this->engine->url());
    $this->context = Developers::context();
    $this->application = Developers::application($this->context, 'Sistema A', 'https://erp.example.test/retorno');
    $issued = Developers::credential($this->context, $this->application, Scope::cases());
    $this->credentialId = $issued->credential['id'];
    $this->token = $issued->reveal();
    $this->narrow = Developers::credential($this->context, $this->application, [Scope::RequestsRead], null, 'Leitura')->reveal();
    $this->fake = new FinalizationFake;
    app()->instance(FinalizationEngine::class, $this->fake);

    app(RateLimiter::class)->clear('');
    $upload = Developers::call('POST', '/api/v1/documents', $this->token, ['Idempotency-Key' => str_pad('chave-doc-', 24, '0')], body: "%PDF-1.7\n% synthetic\n%%EOF\n", contentType: 'application/pdf');
    $version = json_decode((string) $upload->getContent())->latest_version->id;
    $body = json_encode(['document_version_id' => $version, 'signer_email' => 'assinante@example.test', 'purpose_code' => 'document_signature', 'policy' => 'icpbr-pades-rb'], JSON_THROW_ON_ERROR);
    $this->request = json_decode((string) Developers::call('POST', '/api/v1/signing-requests', $this->token, ['Idempotency-Key' => str_pad('chave-req-', 24, '0')], body: $body, contentType: 'application/json')->getContent())->id;
    $member = DB::table('tenant_memberships')->where('tenant_id', $this->context->tenantId)->value('id');
    DB::transaction(function () use ($member): void {
        DB::select('SELECT 1 FROM signing_requests WHERE id = ? FOR NO KEY UPDATE', [$this->request]);
        DB::update('UPDATE signing_invitations SET claimed_at = clock_timestamp() WHERE request_id = ? AND revoked_at IS NULL', [$this->request]);
        DB::update("UPDATE signing_requests SET status = 'open', signer_membership_id = ? WHERE id = ?", [$member, $this->request]);
    });
    $this->signer = new Actor($this->context->tenantId, $this->context->userId);
});

afterEach(function (): void {
    $this->hub->destroy();
});

function arGet(string $path, ?string $token = null): TestResponse
{
    app(RateLimiter::class)->clear('');

    return Developers::call('GET', "/api/v1/signing-requests/$path", $token ?? test()->token);
}

function arConforms(TestResponse $response, string $definition): object
{
    $body = json_decode((string) $response->getContent(), false, 32, JSON_THROW_ON_ERROR);
    expect(Schemas::validator()->validate($body, Schemas::BASE."v1/hub/public-api.schema.json#/\$defs/$definition")->isValid())->toBeTrue((string) $response->getContent());

    return $body;
}

it('reports a request still waiting as unsigned, without a file, and refuses to send one', function (): void {
    $result = arConforms(arGet("{$this->request}/result")->assertOk(), 'SigningResult');
    expect($result->signed_document)->toBeNull()->and($result->validation_decision)->toBeNull()->and($result->environment)->toBe('sandbox');
    expect(arConforms(arGet("{$this->request}/validation")->assertOk(), 'SigningValidation')->validation)->toBeNull();
    $file = arGet("{$this->request}/signed-document");
    expect($file->getStatusCode())->toBe(409)->and($file->headers->get('Content-Type'))->not->toContain('pdf');
});

it('serves the published file with its contract, headers and an audit that holds no content', function (): void {
    $attempt = Finalized::published();

    $result = arConforms(arGet("{$this->request}/result")->assertOk(), 'SigningResult');
    $validation = arConforms(arGet("{$this->request}/validation")->assertOk(), 'SigningValidation');
    $file = arGet("{$this->request}/signed-document");
    expect($file->getStatusCode())->toBe(200, (string) $file->getContent());

    expect($result->status)->toBe('signed')->and($result->validation_decision)->toBe('valid')
        ->and($result->signed_document->size_bytes)->toBe(strlen($file->getContent()))
        ->and($result->signed_document->sha256)->toBe(hash('sha256', $file->getContent()))
        ->and($validation->validation->dimensions->revocation)->toBe('passed')
        ->and($file->getStatusCode())->toBe(200)
        ->and($file->headers->get('Content-Type'))->toBe('application/pdf')
        ->and($file->headers->get('X-Content-Type-Options'))->toBe('nosniff')
        ->and((string) $file->headers->get('Content-Disposition'))->toContain('attachment')
        ->and((string) $file->headers->get('Cache-Control'))->toContain('no-store')->toContain('private')
        ->and($file->headers->get('Set-Cookie'))->toBeNull()
        ->and(json_encode([$result, $validation]))->not->toContain('storage_ref')->not->toContain('.bin')->not->toContain('signed/');
    $audit = DB::table('audit_events')->where('event_type', 'signature.downloaded')->where('target_id', $attempt)->sole();
    expect($audit->actor_type)->toBe('application')->and(json_encode($audit))->not->toContain('synthetic signed artifact');
});

it('refuses an old application reference once its authority was revoked, with no byte and no audit', function (string $revoked): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $ref = $results->forApplication($this->context->tenantId, $this->application, $this->request);
    $who = new ApplicationIdentity($ref->tenantId, $ref->actorId, $this->credentialId);
    expect(fn () => $results->content($ref))->toThrow(DomainRefused::class);
    expect($results->content($ref, $who))->toBeInstanceOf(VersionContent::class);

    match ($revoked) {
        'credential' => app(ApplicationCredentials::class)->revoke($this->context, $this->application, $this->credentialId),
        'application' => app(Applications::class)->disable($this->context, $this->application),
        'user' => app(AuthoritySuspension::class)->suspend('user', $this->context->userId),
        default => app(AuthoritySuspension::class)->suspend('tenant', $this->context->tenantId),
    };

    $refusal = null;
    try {
        $results->content($ref, $who);
    } catch (DomainRefused $refused) {
        $refusal = $refused->refusal;
    }
    expect($refusal)->toBe(Refusal::Forbidden)
        ->and(DB::table('audit_events')->where('event_type', 'signature.downloaded')->count())->toBe(1);
})->with(['application', 'user', 'tenant', 'credential']);

function arRefusal(Closure $read): ?Refusal
{
    try {
        $read();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

it('reauthorizes the metadata of an application at each read', function (string $revoked): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $ref = $results->forApplication($this->context->tenantId, $this->application, $this->request);
    $who = new ApplicationIdentity($ref->tenantId, $ref->actorId, $this->credentialId);
    $other = new ApplicationIdentity($ref->tenantId, '01a29649-0000-7000-8000-000000000000', $this->credentialId);
    $crossed = new ResultRef('01a29649-0000-7000-8000-000000000000', $this->request, 'application', $ref->actorId);
    expect($results->view($ref, $who)->state)->toBe('signed')
        ->and(arRefusal(fn () => $results->view($ref)))->toBe(Refusal::NotFound)
        ->and(arRefusal(fn () => $results->view($ref, $other)))->toBe(Refusal::NotFound)
        ->and(arRefusal(fn () => $results->view($crossed, $who)))->toBe(Refusal::NotFound);

    match ($revoked) {
        'credential' => app(ApplicationCredentials::class)->revoke($this->context, $this->application, $this->credentialId),
        'application' => app(Applications::class)->disable($this->context, $this->application),
        'user' => app(AuthoritySuspension::class)->suspend('user', $this->context->userId),
        default => app(AuthoritySuspension::class)->suspend('tenant', $this->context->tenantId),
    };

    expect(arRefusal(fn () => $results->view($ref, $who)))->toBe(Refusal::Forbidden);
})->with(['application', 'user', 'tenant', 'credential']);

it('lets the Console read the outcome, never the file, only while the developer still has access', function (string $revoked): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $tenant = $this->context->tenantId;
    $ref = $results->forConsole($tenant, $this->context->userId, $this->request);
    $member = (string) DB::table('tenant_memberships')->where('tenant_id', $tenant)->where('user_id', $this->context->userId)->value('id');
    $who = new ApplicationIdentity($tenant, $this->application, $this->credentialId);
    $missing = '01a29649-0000-7000-8000-000000000000';
    $other = Postgres::connect();
    $seen = [];
    DB::listen(function (QueryExecuted $query) use (&$seen, $other, $member): void {
        if ($seen === [] && str_starts_with($query->sql, 'SELECT event_type')) {
            $seen = [Postgres::sqlState($other, "SELECT 1 FROM tenant_memberships WHERE id = '$member' FOR NO KEY UPDATE NOWAIT")];
        }
    });

    expect($results->view($ref)->state)->toBe('signed')->and($seen)->toBe(['55P03'])
        ->and(arRefusal(fn () => $results->content($ref)))->toBe(Refusal::NotFound)
        ->and(arRefusal(fn () => $results->view($ref, $who)))->toBe(Refusal::NotFound)
        ->and(arRefusal(fn () => $results->view(new ResultRef($tenant, $this->request, 'console', $missing))))->toBe(Refusal::Forbidden)
        ->and(arRefusal(fn () => $results->view(new ResultRef($missing, $this->request, 'console', $this->context->userId))))->toBe(Refusal::Forbidden)
        ->and(arRefusal(fn () => $results->view(new ResultRef($tenant, $missing, 'console', $this->context->userId))))->toBe(Refusal::NotFound);

    $requests = app(SigningRequests::class);
    expect($requests->listForConsole($this->context, 5)[0]['id'])->toBe($this->request)
        ->and($requests->findForConsole($this->context, $this->request)['id'])->toBe($this->request);

    app(AuthoritySuspension::class)->suspend($revoked, match ($revoked) {
        'membership' => $member, 'user' => $this->context->userId, default => $tenant,
    });

    expect(arRefusal(fn () => $requests->listForConsole($this->context)))->toBe(Refusal::Forbidden)
        ->and(arRefusal(fn () => $requests->findForConsole($this->context, $this->request)))->toBe(Refusal::Forbidden)
        ->and(arRefusal(fn () => $results->view($ref)))->toBe(Refusal::Forbidden)
        ->and(DB::table('audit_events')->where('event_type', 'signature.downloaded')->count())->toBe(0);
})->with(['user', 'tenant', 'membership']);

it('gives another application the answer of a request that does not exist', function (): void {
    Finalized::published();
    $other = Developers::application($this->context, 'Sistema B', 'https://b.example.test/retorno');
    $token = Developers::credential($this->context, $other, Scope::cases())->reveal();
    $missing = '01a29649-0000-7000-8000-000000000000';

    foreach (['result', 'validation', 'signed-document'] as $leaf) {
        $real = arGet("{$this->request}/$leaf", $token);
        $none = arGet("$missing/$leaf", $token);
        expect($real->getStatusCode())->toBe(404)->and($none->getStatusCode())->toBe(404)
            ->and(preg_replace('/"correlation_id":"[^"]+"/', '', (string) $real->getContent()))->toBe(preg_replace('/"correlation_id":"[^"]+"/', '', (string) $none->getContent()));
    }
});

it('needs the artifacts:read scope, and no cookie or anonymous call works', function (): void {
    Finalized::published();
    foreach (['result', 'validation', 'signed-document'] as $leaf) {
        expect(arGet("{$this->request}/$leaf", $this->narrow)->getStatusCode())->toBe(403);
        app(RateLimiter::class)->clear('');
        expect(Developers::call('GET', "/api/v1/signing-requests/{$this->request}/$leaf", null)->getStatusCode())->toBe(401);
    }
});

it('never returns a signed file for an invalid result, and never for an indeterminate one', function (): void {
    $attempt = Finalized::admitted();
    $this->fake->script('complete', Finalized::artifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('invalid', false, true, true, ['integrity' => 'failed', 'storage' => 'passed'], ['INTEGRITY']));
    Finalized::run($attempt);

    $result = arConforms(arGet("{$this->request}/result")->assertOk(), 'SigningResult');
    $validation = arConforms(arGet("{$this->request}/validation")->assertOk(), 'SigningValidation');

    expect($result->status)->toBe('failed')->and($result->signed_document)->toBeNull()->and($result->validation_decision)->toBe('invalid')
        ->and((array) $validation->validation->dimensions)->toBe(['integrity' => 'failed'])
        ->and(arGet("{$this->request}/signed-document")->getStatusCode())->toBe(409);
});

it('sends no byte while an incident is open or when the stored file no longer matches', function (): void {
    $attempt = Finalized::published();
    $path = $this->hub->path('signed').'/'.DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('storage_ref');

    chmod($path, 0600);
    file_put_contents($path, '%PDF-1.7 tampered ......');
    $file = arGet("{$this->request}/signed-document");

    expect($file->getStatusCode())->toBe(503)->and($file->getContent())->not->toContain('tampered');

    DB::transaction(fn () => app(AttemptOutcomes::class)->openIncident($this->context->tenantId, $attempt, 'test_incident'));
    expect(arGet("{$this->request}/signed-document")->getStatusCode())->toBe(503);
});
