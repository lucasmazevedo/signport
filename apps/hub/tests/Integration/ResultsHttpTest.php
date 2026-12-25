<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Documents\VersionContent;
use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\ResultRef;
use App\Domain\Finalization\ResultState;
use App\Domain\Finalization\SignedResults;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\PublicApi\RequestStatus;
use App\Domain\Refusal;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\AuthoritySuspension;
use App\Http\Middleware\HandleInertiaRequests;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Tests\Support\Dispatch;
use Tests\Support\FinalizationFake;
use Tests\Support\Finalized;
use Tests\Support\Hub;
use Tests\Support\Invited;
use Tests\Support\Postgres;
use Tests\Support\TransportFixture;

/**
 * The result of a signing request over HTTP, for the signer, the owner and a stranger. The published result is a
 * scripted fixture (`Finalized`): what is proved here is who may read what, never that an Engine said `valid`.
 */
final class ResultsBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

beforeEach(function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    [$this->hub] = Hub::withActiveKey();
    config()->set('signport.development_notice', true);
    ResultsBrowser::$cookies = [];
    ResultsBrowser::$csrf = null;
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->engine = TransportFixture::fresh();
    Dispatch::point($this->engine->url());
    $this->p = Invited::people();
    [$this->request, $token] = $this->p->invite(days: 1);
    app(HostedInvitation::class)->claim($this->p->bia, $this->request, hash('sha256', $token));
    $this->signer = new Actor($this->p->owner->tenantId, $this->p->bia);
    $this->fake = new FinalizationFake;
    app()->instance(FinalizationEngine::class, $this->fake);
    app(AccountService::class)->createVerified('Caio Teste', 'caio@example.test', Invited::PASSWORD);
});

afterEach(function (): void {
    $this->hub->destroy();
});

function rs(string $method, string $path, array $server = [], array $form = []): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $headers = ['HTTP_ACCEPT' => 'application/json'];
    if (ResultsBrowser::$csrf !== null) {
        $headers['HTTP_X_XSRF_TOKEN'] = ResultsBrowser::$csrf;
    }
    $response = test()->call($method, Hub::ORIGIN.$path, $form, ResultsBrowser::$cookies, [], [...$headers, ...$server]);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            ResultsBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            ResultsBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function rsSignIn(string $email): void
{
    ResultsBrowser::$cookies = [];
    ResultsBrowser::$csrf = null;
    rs('GET', '/entrar', ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    expect(rs('POST', '/entrar', ['HTTP_X_INERTIA' => 'true'], ['email' => $email, 'password' => Invited::PASSWORD])->getStatusCode())->toBeIn([200, 303]);
}

/** @return array<string, mixed> */
function rsPage(string $path): array
{
    $response = rs('GET', $path, ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    expect($response->getStatusCode())->toBe(200);

    return $response->json('props');
}

it('says what is true at each step and never "signed" before publication', function (): void {
    $attempt = Finalized::admitted();
    rsSignIn('bia@example.test');
    expect(rsPage("/assinaturas/{$this->request}/resultado")['result'])->toMatchArray(['state' => 'received', 'signedAvailable' => false, 'moving' => true]);

    $this->fake->script('complete', Finalized::artifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('invalid', false, true, true, ['integrity' => 'failed'], ['INTEGRITY']));
    Finalized::run($attempt);

    $result = rsPage("/assinaturas/{$this->request}/resultado")['result'];
    expect($result)->toMatchArray(['state' => 'invalid', 'signedAvailable' => false, 'environment' => 'sandbox'])
        ->and($result['validation'])->toMatchArray(['decision' => 'invalid', 'dimensions' => ['integrity' => 'failed']])
        ->and(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(404);
});

it('serves the published result to the signer and to the owner, with safe headers, and audits it', function (): void {
    $attempt = Finalized::published();

    foreach (['bia@example.test', 'ana@example.test'] as $email) {
        rsSignIn($email);
        $page = rsPage("/assinaturas/{$this->request}/resultado")['result'];
        expect($page)->toMatchArray(['state' => 'signed', 'signedAvailable' => true, 'environment' => 'sandbox'])
            ->and($page['validation']['decision'])->toBe('valid')->and(array_keys($page['validation']['dimensions']))->toContain('revocation', 'chain');
        $download = rs('GET', "/assinaturas/{$this->request}/assinado");
        expect($download->getStatusCode())->toBe(200)
            ->and($download->headers->get('Content-Type'))->toBe('application/pdf')
            ->and($download->headers->get('X-Content-Type-Options'))->toBe('nosniff')
            ->and((string) $download->headers->get('Content-Disposition'))->toContain('attachment')->toContain('-assinado-v1.pdf')
            ->and((string) $download->headers->get('Cache-Control'))->toContain('private')
            ->and($download->getContent())->toStartWith('%PDF-')
            ->and(strlen((string) $download->getContent()))->toBe(DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('size_bytes'));
    }
    expect(DB::table('audit_events')->where('event_type', 'signature.downloaded')->where('target_id', $attempt)->count())->toBe(2)
        ->and(json_encode(DB::table('audit_events')->where('event_type', 'signature.downloaded')->get()))->not->toContain('synthetic signed artifact');
});

it('answers a stranger exactly as a request that does not exist', function (): void {
    Finalized::published();
    $missing = '01a29649-0000-7000-8000-000000000000';
    rsSignIn('caio@example.test');

    foreach (['resultado', 'resultado/estado', 'assinado'] as $path) {
        $real = rs('GET', "/assinaturas/{$this->request}/$path");
        $none = rs('GET', "/assinaturas/$missing/$path");
        expect($real->getStatusCode())->toBe(404)->and($none->getStatusCode())->toBe(404)->and(str_replace($this->request, 'X', $real->getContent()))->toBe(str_replace($missing, 'X', $none->getContent()));
    }
});

it('never serves a published file whose bytes changed', function (): void {
    $attempt = Finalized::published();
    rsSignIn('bia@example.test');
    $path = $this->hub->path('signed').'/'.DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('storage_ref');
    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(200);

    chmod($path, 0600);
    file_put_contents($path, '%PDF-1.7 tampered ......');
    $response = rs('GET', "/assinaturas/{$this->request}/assinado");

    expect($response->getStatusCode())->toBe(503)->and($response->getContent())->not->toContain('tampered');
});

it('does not serve the result while an incident of its attempt is open', function (): void {
    $attempt = Finalized::published();
    rsSignIn('bia@example.test');

    DB::transaction(fn () => app(AttemptOutcomes::class)->openIncident($this->p->owner->tenantId, $attempt, 'test_incident'));

    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(503);
});

it('reads the state without changing anything, and never caches it', function (): void {
    $attempt = Finalized::admitted();
    rsSignIn('bia@example.test');
    $before = [DB::table('signing_attempts')->where('id', $attempt)->value('state_version'), DB::table('audit_events')->count(), DB::table('signing_finalizations')->value('state')];

    $response = rs('GET', "/assinaturas/{$this->request}/resultado/estado");
    rs('GET', "/assinaturas/{$this->request}/resultado/estado");

    expect($response->json())->toBe(['state' => 'received', 'moving' => true, 'signedAvailable' => false])
        ->and((string) $response->headers->get('Cache-Control'))->toContain('no-store')
        ->and([DB::table('signing_attempts')->where('id', $attempt)->value('state_version'), DB::table('audit_events')->count(), DB::table('signing_finalizations')->value('state')])->toBe($before);
});

it('counts real signatures on the start page, for the signer and for the sender', function (): void {
    Finalized::published();

    foreach (['bia@example.test', 'ana@example.test'] as $email) {
        rsSignIn($email);
        expect(rsPage('/')['signatureCounts'])->toBe(['pending' => 0, 'processing' => 0, 'done' => 1, 'problem' => 0]);
    }
    rsSignIn('caio@example.test');
    expect(rsPage('/')['signatureCounts'])->toBe(['pending' => 0, 'processing' => 0, 'done' => 0, 'problem' => 0]);
});

it('lists the result state of each signature, and the signed one under Concluídas for both parties', function (): void {
    Finalized::published();
    rsSignIn('bia@example.test');
    $props = rsPage('/assinaturas');
    expect(array_column([...$props['pending'], ...$props['history']], 'resultState'))->toBe(['signed']);
    rsSignIn('ana@example.test');
    expect(array_column(rsPage('/assinaturas')['sent'], 'resultState'))->toBe(['signed']);
});

it('sends no byte while the installation recovers', function (): void {
    Finalized::published();
    rsSignIn('bia@example.test');
    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(200);

    DB::unprepared('SET session_replication_role = replica');
    DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7()");
    DB::unprepared('SET session_replication_role = origin');

    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(503);
});

it('does not let a member that only signs read a result through the library door', function (): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $owner = $this->p->owner;
    $signerOnly = new Actor($owner->tenantId, $this->p->bia);

    expect($results->forLibrary($owner, $this->request)->party)->toBe('library')
        ->and(fn () => $results->forLibrary($signerOnly, $this->request))->toThrow(DomainRefused::class)
        ->and(fn () => $results->forLibrary($owner, '01a29649-0000-7000-8000-000000000000'))->toThrow(DomainRefused::class);
});

function rsRefusal(Closure $read): ?Refusal
{
    try {
        $read();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

function rsDownloads(): int
{
    return DB::table('audit_events')->where('event_type', 'signature.downloaded')->count();
}

function rsMember(string $userId): string
{
    return (string) DB::table('tenant_memberships')->where('tenant_id', test()->p->owner->tenantId)->where('user_id', $userId)->value('id');
}

it('refuses an old reference once the authority behind it was revoked, with no byte and no audit', function (string $party, string $kind): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $userId = $party === 'signer' ? $this->p->bia : $this->p->ana;
    $ref = $party === 'signer' ? $results->forSigner($userId, $this->request) : $results->forLibrary($this->p->owner, $this->request);
    expect($results->content($ref))->toBeInstanceOf(VersionContent::class)->and($results->view($ref)->state)->toBe('signed');
    $before = rsDownloads();

    app(AuthoritySuspension::class)->suspend($kind, match ($kind) {
        'membership' => rsMember($userId), 'user' => $userId, default => $this->p->owner->tenantId,
    });

    expect(rsRefusal(fn () => $results->content($ref)))->toBe(Refusal::NotFound)->and(rsDownloads())->toBe($before)
        ->and(rsRefusal(fn () => $results->view($ref)))->toBe(Refusal::NotFound);
})->with([
    ['signer', 'membership'], ['signer', 'user'], ['signer', 'tenant'], ['library', 'user'], ['library', 'tenant'],
]);

it('gives no byte to the Console, to an unknown party or to a reference that is not bound', function (): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $tenant = $this->p->owner->tenantId;
    $caio = (string) DB::table('users')->where('email', 'caio@example.test')->value('id');
    $refs = [
        new ResultRef($tenant, $this->request, 'console', $this->p->ana),
        new ResultRef($tenant, $this->request, 'unknown', $this->p->ana),
        new ResultRef($tenant, $this->request, 'signer', $caio),
        new ResultRef($tenant, $this->request, 'library', $this->p->bia),
        new ResultRef($tenant, $this->request, 'application', '01a29649-0000-7000-8000-000000000000'),
        new ResultRef('01a29649-0000-7000-8000-000000000000', $this->request, 'signer', $this->p->bia),
    ];

    foreach ($refs as $ref) {
        expect(rsRefusal(fn () => $results->content($ref)))->toBe(Refusal::NotFound, $ref->party)
            // Ana has no developer access: the Console reference is forbidden, every other one does not exist.
            ->and(rsRefusal(fn () => $results->view($ref)))->toBe($ref->party === 'console' ? Refusal::Forbidden : Refusal::NotFound, $ref->party);
    }
    // An invitation of the App is not a request of an application.
    expect(rsRefusal(fn () => $results->forConsole($tenant, $this->p->ana, $this->request)))->toBe(Refusal::NotFound);
    expect(rsDownloads())->toBe(0);
});

it('decides on recovery after taking the recovery lock, not before', function (): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $ref = $results->forLibrary($this->p->owner, $this->request);
    $events = [];
    DB::listen(function (QueryExecuted $query) use (&$events): void {
        if (str_contains($query->sql, 'pg_advisory_xact_lock_shared')) {
            $events[] = 'lock';
        }
        if (str_contains($query->sql, 'service_state') && str_contains($query->sql, 'FROM installation')) {
            $events[] = 'state';
        }
    });
    $results->content($ref);
    expect(array_slice($events, 0, 2))->toBe(['lock', 'state']);
});

it('holds the membership and the attempt it relied on until the read commits', function (string $party): void {
    $attempt = Finalized::published();
    $results = app(SignedResults::class);
    $userId = $party === 'signer' ? $this->p->bia : $this->p->ana;
    $ref = $party === 'signer' ? $results->forSigner($userId, $this->request) : $results->forLibrary($this->p->owner, $this->request);
    $member = rsMember($userId);
    $other = Postgres::connect();
    $seen = [];
    DB::listen(function (QueryExecuted $query) use (&$seen, $other, $member, $attempt): void {
        if ($seen === [] && str_starts_with($query->sql, 'INSERT INTO audit_events')) {
            $seen = [
                Postgres::sqlState($other, "SELECT 1 FROM tenant_memberships WHERE id = '$member' FOR NO KEY UPDATE NOWAIT"),
                Postgres::sqlState($other, "SELECT 1 FROM signing_attempts WHERE id = '$attempt' FOR NO KEY UPDATE NOWAIT"),
            ];
        }
    });

    $results->content($ref);

    expect($seen)->toBe(['55P03', '55P03']);
})->with(['signer', 'library']);

/** @return list<string> the phase of every recorded transfer, sorted */
function rsPhases(): array
{
    return DB::table('audit_events')->where('event_type', 'signature.downloaded')->pluck('details')
        ->map(fn (string $details): string => json_decode($details, true)['phase'])->sort()->values()->all();
}

it('records whether the client asked for a preview or a download', function (): void {
    Finalized::published();
    rsSignIn('bia@example.test');

    foreach (['?preview=1', ''] as $query) {
        $response = rs('GET', "/assinaturas/{$this->request}/assinado$query");
        expect($response->getStatusCode())->toBe(200)
            ->and((string) $response->headers->get('Cache-Control'))->toContain('no-store')->toContain('private');
    }

    expect(rsPhases())->toBe(['download', 'preview']);
});

it('sends no byte and records nothing for a preview parameter it does not know', function (string $query): void {
    Finalized::published();
    rsSignIn('bia@example.test');

    $response = rs('GET', "/assinaturas/{$this->request}/assinado?$query");

    expect($response->getStatusCode())->toBe(422)->and((string) $response->getContent())->not->toContain('%PDF-')
        ->and(rsDownloads())->toBe(0);
})->with(['preview=0', 'preview=', 'preview=true', 'preview=2', 'preview[]=1', 'preview[a]=1']);

it('limits previews and downloads of one person together, before anything is looked up', function (): void {
    Finalized::published();
    $path = "/assinaturas/{$this->request}/assinado";
    rsSignIn('bia@example.test');
    for ($i = 0; $i < 30; $i++) {
        expect(rs('GET', $i % 2 === 0 ? $path : "$path?preview=1")->getStatusCode())->toBe(200);
    }

    foreach ([$path, "$path?preview=1", "$path?preview=0", '/assinaturas/01a29649-0000-7000-8000-000000000000/assinado'] as $refused) {
        $response = rs('GET', $refused);
        expect($response->getStatusCode())->toBe(429)
            ->and((int) $response->headers->get('Retry-After'))->toBeGreaterThanOrEqual(1)->toBeLessThanOrEqual(60)
            ->and((string) $response->headers->get('Cache-Control'))->toContain('no-store')
            ->and((string) $response->getContent())->not->toContain('%PDF-');
    }
    expect(rsDownloads())->toBe(30);

    rsSignIn('ana@example.test');
    expect(rs('GET', $path)->getStatusCode())->toBe(200)->and(rsDownloads())->toBe(31);
});

it('names each state from the stored facts and never calls a closed request anything but signed', function (): void {
    $of = ResultState::of(...);

    expect($of('closed', false, 'signed', null, 'published'))->toBe('signed')
        ->and($of('open', false, 'signing', null, 'admitted'))->toBe('received')
        ->and($of('open', false, 'signing', null, 'completed'))->toBe('processing')
        ->and($of('open', false, 'signing', null, 'validating'))->toBe('validating')
        ->and($of('open', false, 'reconciliation_required', null, null))->toBe('reconciliation')
        ->and($of('open', false, 'signing', null, 'held'))->toBe('reconciliation')
        ->and($of('open', true, 'signing', null, 'failed'))->toBe('reconciliation')
        ->and(RequestStatus::of('open', false, 'signing', 'held'))->toBe('finalizing')
        ->and(RequestStatus::of('open', true, 'signing', 'failed'))->toBe('finalizing')
        ->and($of('open', false, 'failed', 'validation_invalid', 'failed'))->toBe('invalid')
        ->and($of('open', false, 'failed', 'holder_mismatch', 'failed'))->toBe('invalid')
        ->and($of('open', false, 'failed', 'validation_indeterminate', 'failed'))->toBe('not_confirmed')
        ->and($of('open', true, 'failed', null, null))->toBe('expired')
        ->and($of('cancelled', false, null, null, null))->toBe('cancelled')
        ->and($of('expired', false, null, null, null))->toBe('expired')
        ->and($of('open', false, 'awaiting_consent', null, null))->toBe('awaiting_signature');
});

it('offers no signed file while an incident of its attempt is open, as the download refuses it', function (): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $ref = $results->forLibrary($this->p->owner, $this->request);
    expect($results->view($ref)->signedAvailable)->toBeTrue();

    $attempt = (string) DB::table('signing_attempts')->where('signing_request_id', $this->request)->value('id');
    DB::transaction(fn () => app(AttemptOutcomes::class)->openIncident($this->p->owner->tenantId, $attempt, 'test_incident'));

    expect($results->view($ref)->signedAvailable)->toBeFalse();
});
