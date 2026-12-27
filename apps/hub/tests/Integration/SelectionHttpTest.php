<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Applications\Applications;
use App\Domain\Applications\Scope;
use App\Domain\Consent\Consents;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Installation\Keys\KeyAdministration;
use App\Domain\Installation\Keys\RevocationReason;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRefused;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\DeveloperContext;
use App\Http\Middleware\HandleInertiaRequests;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\SelectionJwsVerifier;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Tests\Support\Developers;
use Tests\Support\Dispatch;
use Tests\Support\Hub;
use Tests\Support\Issuance;
use Tests\Support\Streams;
use Tests\Support\TransportFixture;

// The browser routes of the signing selection: the installation key, a scripted Engine and bytes that are no certificate.

const SEL_PASSWORD = 'synthetic correct horse battery';
const SEL_DER = "\x30\x03\x02\x01\x01";

final class SelectionBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

beforeEach(function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    [$this->hub, $this->kid] = Hub::withActiveKey();
    config()->set('signport.console_origin', 'https://console.example.test');
    config()->set('signport.browser_selection', true);
    $this->engine = TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url(), 'synthetic-token-0123456789abcdefghijklmnop', 600, 90);
    $accounts = app(AccountService::class);
    $this->ana = $accounts->createVerified('Ana Teste', 'ana@example.test', SEL_PASSWORD);
    $accounts->createVerified('Bia Teste', 'bia@example.test', SEL_PASSWORD);
    $actor = new Actor((string) DB::table('tenants')->where('owner_user_id', $this->ana)->value('id'), $this->ana);
    $document = app(DocumentIntake::class)->createDocument($actor, Streams::of(Streams::pdf(3_000, 'ana')), 'Contrato.pdf');
    selSignIn('ana@example.test');
    $started = sel('POST', "/documentos/{$document->documentId}/versoes/1/assinatura");
    expect($started->getStatusCode())->toBe(303);
    $this->request = basename((string) $started->headers->get('Location'));
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @param array<string, string> $server */
function sel(string $method, string $path, ?string $body = null, array $server = []): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $headers = ['HTTP_ACCEPT' => 'application/json'];
    if (SelectionBrowser::$csrf !== null) {
        $headers['HTTP_X_XSRF_TOKEN'] = SelectionBrowser::$csrf;
    }
    if ($body !== null) {
        $headers['CONTENT_TYPE'] = 'application/json';
    }
    $response = test()->call($method, Hub::ORIGIN.$path, [], SelectionBrowser::$cookies, [], [...$headers, ...$server], $body);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            SelectionBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            SelectionBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function selSignIn(string $email): void
{
    SelectionBrowser::$cookies = [];
    SelectionBrowser::$csrf = null;
    $inertia = ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? ''];
    sel('GET', '/entrar', null, $inertia);
    expect(sel('POST', '/entrar', (string) json_encode(['email' => $email, 'password' => SEL_PASSWORD]), ['HTTP_X_INERTIA' => 'true'])->getStatusCode())->toBeIn([200, 303]);
}

/** @param array<mixed> $changes */
function selReceipt(string $jti, array $changes = []): string
{
    return (string) json_encode([...['jti' => $jti, 'certificateDerB64' => base64_encode(SEL_DER), 'chainDerB64' => [base64_encode(SEL_DER)]], ...$changes]);
}

function selDescribes(TransportFixture $engine, int $status = 200): void
{
    $engine->script('POST', '/v1/certificates/inspect', [['status' => $status, 'body' => json_encode([
        'certificate_sha256' => hash('sha256', SEL_DER), 'subject' => 'S', 'issuer' => 'I', 'serial_number_hex' => '01',
        'not_before' => '2029-01-01T00:00:00Z', 'not_after' => '2031-01-01T00:00:00Z',
        'key' => ['algorithm' => 'RSA', 'size_bits' => 2048], 'key_usage' => ['digitalSignature'],
    ])]]);
}

function selNothingAccepted(): void
{
    expect(DB::table('selection_receipts')->count())->toBe(0)
        ->and(DB::table('selection_authorizations')->where('status', 'accepted')->count())->toBe(0);
}

it('issues an authorization signed with the key of the installation', function (): void {
    $response = sel('POST', "/assinaturas/{$this->request}/selecao");

    expect($response->getStatusCode())->toBe(200)
        ->and($response->headers->get('Cache-Control'))->toContain('no-store')
        ->and(array_keys($response->json()))->toBe(['authorization', 'jti']);
    $key = app(SigningKeyring::class)->decide(fn (SigningKeyring $keys): ?Es256PublicKey => $keys->verificationKey($this->kid));
    $verified = (new SelectionJwsVerifier(app(SchemaValidator::class)))->verify($response->json('authorization'),
        fn (string $kid): ?Es256PublicKey => $kid === $this->kid ? $key : null);
    expect($verified->claims->transactionId)->toBe($this->request)
        ->and($verified->claims->jti)->toBe($response->json('jti'));
});

it('accepts one receipt, keeps only the digest and repeats nothing of the certificate', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selDescribes($this->engine);
    expect(sel('GET', "/assinaturas/{$this->request}/selecao")->json())->toBe(['state' => 'clear']);

    $response = sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti));

    expect($response->getStatusCode())->toBe(200)->and($response->json())->toBe(['state' => 'accepted'])
        ->and(DB::table('selection_receipts')->sole()->certificate_sha256)->toBe(hash('sha256', SEL_DER))
        ->and(sel('GET', "/assinaturas/{$this->request}/selecao")->json())->toBe(['state' => 'accepted', 'jti' => $jti])
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(409)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(409)
        ->and(DB::table('signing_attempts')->count())->toBe(0);
});

it('is not found for another person, whatever the route', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selSignIn('bia@example.test');

    expect(sel('GET', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(404)
        ->and($this->engine->log())->toBe([]);
    selNothingAccepted();
});

it('lets the signer withdraw their own selection and select again, keeping the history', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selDescribes($this->engine);
    sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->assertOk();
    expect(sel('GET', "/assinaturas/{$this->request}/selecao")->json())->toBe(['state' => 'accepted', 'jti' => $jti]);

    $withdraw = fn (string $named): TestResponse => sel('POST', "/assinaturas/{$this->request}/selecao/retirada", (string) json_encode(['jti' => $named]));
    expect($withdraw($jti)->json())->toBe(['state' => 'clear'])
        ->and($withdraw($jti)->json())->toBe(['state' => 'clear']);

    $record = DB::table('selection_authorizations')->where('jti', $jti)->first();
    expect($record?->status)->toBe('revoked')
        ->and($record?->revocation_reason)->toBe('signer_withdrawn')
        ->and(DB::table('selection_receipts')->count())->toBe(1);
    $events = DB::table('audit_events')->where('event_type', 'selection.invalidated')->get();
    expect($events)->toHaveCount(1)
        ->and($events[0]->actor_type)->toBe('user')
        ->and($events[0]->actor_id)->toBe($this->ana);
    // The old authorization is gone for good; a new one can be issued and accepted.
    expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(409);
    $second = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selDescribes($this->engine);
    sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($second))->assertOk();
    // A late repetition of the first withdrawal does not touch the new selection.
    expect($withdraw($jti)->getStatusCode())->toBe(409)
        ->and(sel('GET', "/assinaturas/{$this->request}/selecao")->json('jti'))->toBe($second);
});

it('lets nobody else withdraw it', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    $path = "/assinaturas/{$this->request}/selecao/retirada";
    $body = (string) json_encode(['jti' => $jti]);
    selSignIn('bia@example.test');
    expect(sel('POST', $path, $body)->getStatusCode())->toBe(404);
    selSignIn('ana@example.test');
    SelectionBrowser::$csrf = null;
    expect(sel('POST', $path, $body)->getStatusCode())->toBe(403)
        ->and(DB::table('selection_authorizations')->where('status', 'revoked')->count())->toBe(0)
        ->and(DB::table('audit_events')->where('event_type', 'selection.invalidated')->count())->toBe(0);
});

it('takes only the closed withdrawal body', function (string $body): void {
    sel('POST', "/assinaturas/{$this->request}/selecao");

    expect(sel('POST', "/assinaturas/{$this->request}/selecao/retirada", $body)->getStatusCode())->toBe(422)
        ->and(DB::table('selection_authorizations')->where('status', 'revoked')->count())->toBe(0);
})->with(['{}', '{"jti":1}', '{"jti":"x","reason":"security"}', 'x']);

it('does not exist unless switched on', function (mixed $switch): void {
    config()->set('signport.browser_selection', $switch);

    expect(sel('GET', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($this->request))->getStatusCode())->toBe(404)
        ->and(DB::table('selection_authorizations')->count())->toBe(0);
    // Nothing about the routes shows: neither the body rules nor the request bound.
    for ($i = 0; $i < 12; $i++) {
        expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", '[]')->getStatusCode())->toBe(404);
    }
})->with([false, null, 'true', 1]);

it('refuses every other operating mode', function (string $mode): void {
    config()->set('signport.operating_mode', $mode);

    expect(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBeIn([404, 503])
        ->and(DB::table('selection_authorizations')->count())->toBe(0);
})->with(['production', 'prealpha', '']);

it('needs the session token to change anything', function (): void {
    SelectionBrowser::$csrf = null;

    expect(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(403)
        ->and(DB::table('selection_authorizations')->count())->toBe(0);
});

it('tells the signer page whether it may offer the selection', function (mixed $switch, bool $open): void {
    config()->set('signport.browser_selection', $switch);
    $page = sel('GET', "/assinaturas/{$this->request}", null, ['HTTP_X_INERTIA' => 'true',
        'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);

    expect($page->getStatusCode())->toBe(200)->and($page->json('props.selectionOpen'))->toBe($open);
})->with([[true, true], [false, false], ['true', false]]);

it('takes only the closed receipt body', function (string $body): void {
    sel('POST', "/assinaturas/{$this->request}/selecao");

    expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", $body)->getStatusCode())->toBe(422)
        ->and($this->engine->log())->toBe([]);
    selNothingAccepted();
})->with([
    'not an object' => ['[]'],
    'a missing member' => ['{"jti":"a","certificateDerB64":"MAMCAQE="}'],
    'an extra member' => ['{"jti":"a","certificateDerB64":"MAMCAQE=","chainDerB64":[],"sha256":"x"}'],
    'a duplicated member' => ['{"jti":"a","jti":"b","certificateDerB64":"MAMCAQE=","chainDerB64":[]}'],
    'a chain that is text' => ['{"jti":"a","certificateDerB64":"MAMCAQE=","chainDerB64":"MAMCAQE="}'],
    'a certificate that is no DER' => ['{"jti":"a","certificateDerB64":"AAAA","chainDerB64":[]}'],
]);

it('keeps the selection pending when the Engine cannot answer', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selDescribes($this->engine, 503);

    expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(503)
        ->and(DB::table('selection_authorizations')->value('status'))->toBe('pending');
    selNothingAccepted();
});

it('asks the Engine nothing once the key of the authorization is revoked', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--reason' => 'compromise', '--force' => true]);

    expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(409)
        ->and($this->engine->log())->toBe([])
        ->and(DB::table('audit_events')->where('event_type', 'selection.receipt_refused')->value('details'))->toContain('key_untrusted');
    selNothingAccepted();
});

it('bounds the issuances of one person', function (): void {
    $statuses = [];
    for ($i = 0; $i < 11; $i++) {
        $statuses[] = sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode();
    }

    expect($statuses)->toBe([...array_fill(0, 10, 200), 429]);
});

// The rest of a signature from the signer's page (ADR-0023): the attempt start and the raw signature. The "signature"
// is repeated bytes: nothing here signs or validates anything.

function selAttemptBody(): string
{
    return (string) json_encode(['certificate_der_b64' => base64_encode(SEL_DER), 'chain_der_b64' => [base64_encode(SEL_DER)]]);
}

function selSelected(object $test): void
{
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $jti = sel('POST', "/assinaturas/{$test->request}/selecao")->json('jti');
    selDescribes($test->engine);
    expect(sel('POST', "/assinaturas/{$test->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(200);
}

/** Attempt started by the route, preparation, consent and issuance. @return array{string, string, array<string, mixed>} */
function selIssued(object $test): array
{
    selDescribes($test->engine);
    $started = sel('POST', "/api/v1/local/signing-requests/{$test->request}/attempts", selAttemptBody());
    expect($started->getStatusCode())->toBe(201)->and(array_keys($started->json()))->toBe(['attempt_id'])
        ->and($started->headers->get('Cache-Control'))->toContain('no-store');
    $attempt = $started->json('attempt_id');
    $actor = new Actor((string) DB::table('signing_requests')->where('id', $test->request)->value('tenant_id'), $test->ana);
    $test->engine->script('POST', '/v1/pdf/preparations', [['status' => 201, 'body' => Dispatch::created($attempt, (string) Str::uuid7())]]);
    Dispatch::dispatcher()->create($actor->tenantId, $attempt);
    Issuance::answer($attempt);
    $consents = app(Consents::class);
    $consents->record($actor, $attempt, $consents->preview($actor, $attempt)->sha256);
    // The page of the recorded consent leads back to the request, where the signature is asked for.
    $recorded = sel('GET', "/consent/{$attempt}", server: ['HTTP_ACCEPT' => 'text/html']);
    expect($recorded->getStatusCode())->toBe(200)->and((string) $recorded->getContent())->toContain("href=\"/assinaturas/{$test->request}\"");

    $issued = sel('POST', '/api/v1/local/authorizations', (string) json_encode(['attempt_id' => $attempt]));
    expect($issued->getStatusCode())->toBe(201);
    $claims = json_decode((string) base64_decode(strtr(explode('.', $issued->json('jws'))[1], '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR);
    foreach (['signed_attributes_digest_b64', 'digest_algorithm', 'signature_algorithm', 'certificate_sha256'] as $field) {
        expect($issued->json($field))->toBe($claims[$field]);
    }

    return [$attempt, $issued->json('jws'), $claims];
}

function selConsume(string $attempt, string $token, array $claims): void
{
    app(ConsumeAuthorization::class)->consume(new ConsumeRequest($token, $attempt, $claims['certificate_sha256'],
        $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8));
}

function selSignature(array $claims, string $byte = 's', ?string $certificate = null): string
{
    return (string) json_encode(['certificate_sha256' => $certificate ?? $claims['certificate_sha256'],
        'signature_algorithm' => 'RSA_PKCS1_V1_5', 'signature_b64' => base64_encode(str_repeat($byte, 256))]);
}

it('signing: goes from the selection to the receipt of the signature, once', function (): void {
    selSelected($this);
    [$attempt, $token, $claims] = selIssued($this);
    $path = "/api/v1/local/attempts/{$attempt}/signature";
    // Not before the authorization is consumed.
    expect(sel('POST', $path, selSignature($claims))->getStatusCode())->toBe(409)
        ->and(DB::table('signing_results')->count())->toBe(0);
    selConsume($attempt, $token, $claims);

    // A person of another workspace finds nothing, with the right body.
    selSignIn('bia@example.test');
    expect(sel('POST', $path, selSignature($claims))->getStatusCode())->toBe(404)
        ->and(DB::table('signing_results')->count())->toBe(0);
    selSignIn('ana@example.test');
    expect(sel('POST', $path, selSignature($claims, certificate: str_repeat('0', 64)))->getStatusCode())->toBe(409)
        ->and(DB::table('signing_results')->count())->toBe(0);
    $first = sel('POST', $path, selSignature($claims));
    expect($first->getStatusCode())->toBe(200)->and($first->json())->toBe(['attempt_id' => $attempt, 'repeated' => false])
        ->and($first->headers->get('Cache-Control'))->toContain('no-store')
        ->and(sel('POST', $path, selSignature($claims))->json('repeated'))->toBeTrue()
        ->and(sel('POST', $path, selSignature($claims, 't'))->getStatusCode())->toBe(409)
        ->and(DB::table('signing_results')->count())->toBe(1)
        ->and(json_encode(DB::table('audit_events')->get()))->not->toContain(base64_encode(str_repeat('s', 256)));
});

it('signing: sends the preparation once as the attempt starts, and keeps it when the Engine does not answer', function (): void {
    selSelected($this);
    selDescribes($this->engine);
    $this->engine->script('POST', '/v1/pdf/preparations', [['status' => 503, 'body' => '{}']]);

    $started = sel('POST', "/api/v1/local/signing-requests/{$this->request}/attempts", selAttemptBody());

    expect($started->getStatusCode())->toBe(201)
        ->and(array_count_values(array_column($this->engine->log(), 'path'))['/v1/pdf/preparations'] ?? 0)->toBe(1)
        ->and(DB::table('engine_dispatches')->count())->toBe(1)
        ->and(DB::table('signing_attempts')->value('status'))->toBe('preparing');
});

it('signing: starts no attempt without an accepted selection, for another certificate or for another person', function (): void {
    $path = "/api/v1/local/signing-requests/{$this->request}/attempts";
    selDescribes($this->engine);
    expect(sel('POST', $path, selAttemptBody())->getStatusCode())->toBe(409)->and($this->engine->log())->toBe([]);
    selSelected($this);
    // Another certificate, well formed and described as itself: only the selection refuses it.
    $other = "\x30\x03\x02\x01\x02";
    $this->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer(der: $other)]]);
    $body = (string) json_encode(['certificate_der_b64' => base64_encode($other), 'chain_der_b64' => [base64_encode($other)]]);
    expect(sel('POST', $path, $body)->getStatusCode())->toBe(409)
        ->and(DB::table('audit_events')->where('event_type', 'selection.use_refused')->value('details'))->toContain('selection_mismatch');
    selSignIn('bia@example.test');
    expect(sel('POST', $path, selAttemptBody())->getStatusCode())->toBe(404)
        ->and(DB::table('signing_attempts')->count())->toBe(0);
});

it('signing: refuses both routes without a session, without the token, switched off or with another body', function (): void {
    $start = "/api/v1/local/signing-requests/{$this->request}/attempts";
    $submit = "/api/v1/local/attempts/{$this->request}/signature";
    foreach (['[]', '{"certificate_der_b64":"MAMCAQE="}', '{"certificate_der_b64":"MAMCAQE=","chain_der_b64":[],"tenant_id":"x"}'] as $body) {
        expect(sel('POST', $start, $body)->getStatusCode())->toBe(422);
    }
    expect(sel('POST', $submit, '{"certificate_sha256":"x"}')->getStatusCode())->toBe(422);
    SelectionBrowser::$csrf = null;
    expect(sel('POST', $start, selAttemptBody())->getStatusCode())->toBe(403);
    SelectionBrowser::$cookies = [];
    expect(sel('POST', $start, selAttemptBody())->getStatusCode())->toBeIn([401, 403]);
    config()->set('signport.browser_selection', false);
    expect(sel('POST', $start, selAttemptBody())->getStatusCode())->toBe(404)
        ->and(sel('POST', $submit, '{}')->getStatusCode())->toBe(404)
        ->and($this->engine->log())->toBe([]);
});

it('signing: a key revocation ends the unconsumed attempt and withdraws the selection', function (): void {
    selSelected($this);
    [$attempt, $token, $claims] = selIssued($this);

    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--reason' => 'compromise', '--force' => true]);

    $ended = DB::table('signing_attempts')->where('id', $attempt)->first();
    expect([$ended->status, $ended->failure_code])->toBe(['cancelled', 'selection_key_revoked'])
        ->and(DB::table('selection_authorizations')->value('revocation_reason'))->toBe('key_revoked')
        ->and(DB::table('local_authorizations')->value('status'))->toBe('revoked')
        ->and(DB::table('signing_requests')->where('id', $this->request)->value('status'))->toBe('open')
        ->and(fn () => selConsume($attempt, $token, $claims))->toThrow(ConsumeRefused::class);
});

it('signing: a key revocation leaves a consumed attempt and its selection', function (): void {
    selSelected($this);
    [$attempt, $token, $claims] = selIssued($this);
    selConsume($attempt, $token, $claims);

    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--reason' => 'compromise', '--force' => true]);

    expect(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('signing')
        ->and(DB::table('selection_authorizations')->value('status'))->toBe('accepted');
});

it('signing: nothing is consumed under a selection whose key is revoked, even with a token of a newer key', function (): void {
    selSelected($this);
    $new = app(KeyAdministration::class)->generate();
    app(KeyAdministration::class)->rotate($new);
    $issued = selIssued($this);
    // An interruption after the revocation committed and before its effects: the consumption still refuses.
    app()->instance(Checkpoints::class, new class implements Checkpoints
    {
        public function reached(string $point): void
        {
            if ($point === 'revoke:committed') {
                throw new RuntimeException('interrupted');
            }
        }
    });
    app()->forgetInstance(KeyAdministration::class);

    expect(fn () => app(KeyAdministration::class)->revoke($this->kid, RevocationReason::Compromise))->toThrow(RuntimeException::class)
        ->and(DB::table('selection_authorizations')->value('status'))->toBe('accepted')
        ->and(fn () => selConsume(...$issued))->toThrow(ConsumeRefused::class)
        ->and(DB::table('local_authorizations')->value('status'))->toBe('issued');

    // The repair finishes it.
    app()->forgetInstance(Checkpoints::class);
    app()->forgetInstance(KeyAdministration::class);
    Hub::must('signport:keys:reconcile');
    expect(DB::table('selection_authorizations')->value('revocation_reason'))->toBe('key_revoked')
        ->and(DB::table('signing_attempts')->value('status'))->toBe('cancelled');
});

/** A revocation killed after it committed and before any effect, then the process repaired. */
function selRevokeInterrupted(string $kid): void
{
    app()->instance(Checkpoints::class, new class implements Checkpoints
    {
        public function reached(string $point): void
        {
            if ($point === 'revoke:committed') {
                throw new RuntimeException('interrupted');
            }
        }
    });
    app()->forgetInstance(KeyAdministration::class);
    try {
        app(KeyAdministration::class)->revoke($kid, RevocationReason::Compromise);
    } finally {
        app()->forgetInstance(Checkpoints::class);
        app()->forgetInstance(KeyAdministration::class);
    }
}

/** A request made by an integration application, which Ana accepts. @return array{DeveloperContext, string} developer, application */
function selFromApplication(object $test): array
{
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    config()->set('signport.development_notice', true);
    config()->set('signport.deployment', 'self_hosted');
    $context = Developers::context();
    $application = Developers::application($context, 'Sistema A', 'https://erp.example.test/retorno');
    $token = Developers::credential($context, $application, Scope::cases())->reveal();
    app(RateLimiter::class)->clear('');
    $version = Developers::call('POST', '/api/v1/documents', $token, ['Idempotency-Key' => str_pad('chave-doc-', 24, '0')],
        body: "%PDF-1.7\n% synthetic\n%%EOF\n", contentType: 'application/pdf')->json('latest_version.id');
    $test->request = Developers::call('POST', '/api/v1/signing-requests', $token, ['Idempotency-Key' => str_pad('chave-req-', 24, '0')],
        body: (string) json_encode(['document_version_id' => $version, 'signer_email' => 'ana@example.test', 'purpose_code' => 'document_signature', 'policy' => 'icpbr-pades-rb']),
        contentType: 'application/json')->json('id');
    // What accepting the link writes; the link itself is covered by the invitation tests.
    DB::transaction(function () use ($test, $context): void {
        $member = (string) Str::uuid7();
        DB::insert("INSERT INTO tenant_memberships (id, tenant_id, user_id, role, status) VALUES (?, ?, ?, 'signer', 'active')", [$member, $context->tenantId, $test->ana]);
        DB::select('SELECT 1 FROM signing_requests WHERE id = ? FOR NO KEY UPDATE', [$test->request]);
        DB::update('UPDATE signing_invitations SET claimed_at = clock_timestamp() WHERE request_id = ? AND revoked_at IS NULL', [$test->request]);
        DB::update("UPDATE signing_requests SET status = 'open', signer_membership_id = ? WHERE id = ?", [$member, $test->request]);
    });
    selSignIn('ana@example.test');

    return [$context, $application];
}

it('signing: a disabled application starts no attempt, and no Engine sees the certificate', function (): void {
    [$context, $application] = selFromApplication($this);
    selSelected($this);
    app(Applications::class)->disable($context, $application);
    selDescribes($this->engine);

    expect(sel('POST', "/api/v1/local/signing-requests/{$this->request}/attempts", selAttemptBody())->getStatusCode())->toBe(404)
        ->and(DB::table('signing_attempts')->count())->toBe(0);
});

it('signing: an application disabled after the issuance stops the consumption', function (): void {
    [$context, $application] = selFromApplication($this);
    selSelected($this);
    [$attempt, $token, $claims] = selIssued($this);
    app(Applications::class)->disable($context, $application);

    expect(fn () => selConsume($attempt, $token, $claims))->toThrow(ConsumeRefused::class)
        ->and(DB::table('local_authorizations')->value('status'))->toBe('issued')
        ->and(DB::table('signing_attempts')->value('status'))->toBe('awaiting_signature');
});

it('signing: the private key is gone even when withdrawing the selections fails', function (bool $interrupted): void {
    selSelected($this);
    selIssued($this);
    DB::unprepared("CREATE FUNCTION sel_block() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN RAISE EXCEPTION 'synthetic'; END \$\$;
        CREATE TRIGGER sel_block BEFORE UPDATE ON selection_authorizations FOR EACH ROW EXECUTE FUNCTION sel_block()");
    try {
        if ($interrupted) {
            expect(fn () => selRevokeInterrupted($this->kid))->toThrow(RuntimeException::class);
            expect(Hub::files()->privateKeys())->toContain($this->kid);
        }
        expect(fn () => $interrupted ? Hub::must('signport:keys:reconcile') : app(KeyAdministration::class)->revoke($this->kid, RevocationReason::Compromise))->toThrow(Throwable::class);
        expect(Hub::files()->privateKeys())->not->toContain($this->kid)
            ->and(DB::table('selection_authorizations')->value('status'))->toBe('accepted');
    } finally {
        DB::unprepared('DROP TRIGGER sel_block ON selection_authorizations; DROP FUNCTION sel_block()');
    }
    Hub::must('signport:keys:reconcile');
    expect(DB::table('selection_authorizations')->value('revocation_reason'))->toBe('key_revoked');
})->with([false, true]);
