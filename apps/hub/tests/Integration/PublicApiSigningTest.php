<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\Scope;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\DocumentIntake;
use App\Domain\DomainRefused;
use App\Domain\PublicApi\Entitlements;
use App\Domain\PublicApi\SigningRequests;
use App\Domain\Tenancy\Actor;
use Illuminate\Cache\RateLimiter;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Tests\Support\Child;
use Tests\Support\Developers;
use Tests\Support\Hub;
use Tests\Support\Schemas;
use Tests\Support\Streams;

/** MVP-3 part B: documents and signing requests of the public API, on a real PostgreSQL. Synthetic data only. */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    config()->set('signport.development_notice', true);
    config()->set('signport.deployment', 'self_hosted');
    $this->context = Developers::context();
    $this->application = Developers::application($this->context, 'Sistema A', 'https://erp.example.test/retorno');
    $this->issued = Developers::credential($this->context, $this->application, Scope::cases());
    $this->token = $this->issued->reveal();
});

afterEach(function (): void {
    $this->hub->destroy();
});

const SIGNER = 'assinante@example.test';

function pdfBytes(string $marker = 'um'): string
{
    return "%PDF-1.7\n% synthetic $marker\n%%EOF\n";
}

function apiKey(string $name): string
{
    return str_pad("chave-$name-", 24, '0');
}

function upload(string $token, string $key, string $bytes, string $path = '/api/v1/documents', array $headers = []): TestResponse
{
    app(RateLimiter::class)->clear('');

    return Developers::call('POST', $path, $token, ['Idempotency-Key' => $key] + $headers, body: $bytes, contentType: 'application/pdf');
}

/** @param array<string, mixed> $fields */
function ask(string $token, string $key, string $version, array $fields = []): TestResponse
{
    $body = $fields + ['document_version_id' => $version, 'signer_email' => SIGNER, 'purpose_code' => 'document_signature', 'policy' => 'icpbr-pades-rb'];

    return Developers::call('POST', '/api/v1/signing-requests', $token, ['Idempotency-Key' => $key], body: json_encode($body, JSON_THROW_ON_ERROR), contentType: 'application/json');
}

function api(string $method, string $path, string $token): TestResponse
{
    return Developers::call($method, "/api/v1/$path", $token);
}

function conforms(TestResponse $response, string $definition): object
{
    $body = json_decode((string) $response->getContent(), false, 32, JSON_THROW_ON_ERROR);
    $schema = str_contains($definition, '.json') ? $definition : "v1/hub/public-api.schema.json#/\$defs/$definition";
    expect(Schemas::validator()->validate($body, Schemas::BASE.$schema)->isValid())->toBeTrue((string) $response->getContent());

    return $body;
}

function refused(TestResponse $response, int $status, string $code): void
{
    expect($response->getStatusCode())->toBe($status, (string) $response->getContent())
        ->and(conforms($response, 'v1/errors.schema.json#/$defs/HttpError')->code)->toBe($code);
}

/** @return object a document uploaded by the application */
function document(string $token, string $name = 'base', string $marker = 'um'): object
{
    return conforms(upload($token, apiKey($name), pdfBytes($marker))->assertCreated(), 'Document');
}

/** @return object a signing request with its first link */
function requested(string $token, string $version, string $name = 'pedido', array $fields = []): object
{
    return conforms(ask($token, apiKey($name), $version, $fields)->assertCreated(), 'SigningRequestCreated');
}

function identity(object $test): ApplicationIdentity
{
    return new ApplicationIdentity($test->context->tenantId, $test->application, $test->issued->credential['id']);
}

function apiChild(object $test, string $action, string $key, string $target, array $environment = []): Child
{
    $who = identity($test);

    return $test->hub->child($environment, base_path('tests/Support/public-api-child.php'), $action, $who->tenantId, $who->applicationId, $who->credentialId, $key, $target);
}

function apiWaiters(int $sessions): void
{
    $deadline = hrtime(true) + 40_000_000_000;
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(5_000);
    }
}

/** A second database session of the test, outside the one the framework uses. */
function otherSession(): PDO
{
    $c = config('database.connections.pgsql');

    return new PDO("pgsql:host={$c['host']};port={$c['port']};dbname={$c['database']}", $c['username'], $c['password'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}

/** Moves a request's window into the past, which no statement of the application can do. */
function age(string $requestId, string $expiresIn = '-1 second'): void
{
    DB::unprepared('ALTER TABLE application_signing_requests DISABLE TRIGGER USER');
    DB::update("UPDATE application_signing_requests SET created_at = clock_timestamp() - interval '2 hours', expires_at = clock_timestamp() + ?::interval WHERE request_id = ?", [$expiresIn, $requestId]);
    DB::unprepared('ALTER TABLE application_signing_requests ENABLE TRIGGER USER');
}

function tokenOf(string $url): string
{
    return explode('#t=', $url)[1];
}

it('takes a document and a request through the whole public journey, in the published contract', function (): void {
    $first = upload($this->token, apiKey('doc'), pdfBytes(), headers: ['X-File-Name' => rawurlencode('contrato sigiloso.pdf')]);
    $created = conforms($first->assertCreated()->assertHeaderMissing('Idempotent-Replay'), 'Document');
    $again = upload($this->token, apiKey('doc'), pdfBytes(), headers: ['X-File-Name' => rawurlencode('contrato sigiloso.pdf')]);
    $again->assertOk()->assertHeader('Idempotent-Replay', 'true');
    expect(conforms($again, 'Document'))->toEqual($created)
        ->and(DB::table('documents')->count())->toBe(1)
        ->and(DB::table('document_versions')->count())->toBe(1)
        ->and($created->latest_version->sha256)->toBe(hash('sha256', pdfBytes()))
        ->and($created->latest_version->size_bytes)->toBe(strlen(pdfBytes()));
    refused(upload($this->token, apiKey('doc'), pdfBytes('outro')), 409, 'IDEMPOTENCY_CONFLICT');
    refused(upload($this->token, apiKey('doc'), pdfBytes()), 409, 'IDEMPOTENCY_CONFLICT'); // another file name is other content

    $path = "/api/v1/documents/{$created->id}/versions";
    $second = conforms(upload($this->token, apiKey('v2'), pdfBytes('dois'), $path)->assertCreated(), 'DocumentVersion');
    expect($second->number)->toBe(2)
        ->and(conforms(upload($this->token, apiKey('v2'), pdfBytes('dois'), $path)->assertOk(), 'DocumentVersion'))->toEqual($second)
        ->and(DB::table('document_versions')->count())->toBe(2);
    $read = conforms(api('GET', "documents/{$created->id}", $this->token)->assertOk(), 'Document');
    expect($read->latest_version->id)->toBe($second->id)->and((string) json_encode($read))->not->toContain('sigiloso');

    // The version asked for stays the version of the request, though a newer one exists.
    $fields = ['external_reference' => 'pedido:42', 'return_url' => 'https://erp.example.test/retorno', 'expires_in_seconds' => 7200];
    $request = requested($this->token, $created->latest_version->id, fields: $fields);
    expect($request->status)->toBe('awaiting_signer')
        ->and($request->document_version_id)->toBe($created->latest_version->id)
        ->and($request->external_reference)->toBe('pedido:42')
        ->and($request->signing_url)->toStartWith(Hub::ORIGIN."/sign/{$request->id}#t=")
        ->and(strlen(tokenOf($request->signing_url)))->toBe(43)
        ->and(strtotime($request->expires_at) - strtotime($request->created_at))->toBe(7200);
    $replay = ask($this->token, apiKey('pedido'), $created->latest_version->id, $fields);
    $replay->assertOk()->assertHeader('Idempotent-Replay', 'true');
    $body = conforms($replay, 'SigningRequestReplay');
    expect($body->replayed)->toBeTrue()->and($body->id)->toBe($request->id)->and($replay->getContent())->not->toContain('#t=');
    refused(ask($this->token, apiKey('pedido'), $created->latest_version->id, ['external_reference' => 'pedido:43'] + $fields), 409, 'IDEMPOTENCY_CONFLICT');
    refused(ask($this->token, apiKey('pedido'), $second->id, $fields), 409, 'IDEMPOTENCY_CONFLICT');

    // Only the hash of the link exists, and no address in the clear.
    $stored = DB::table('signing_invitations')->where('request_id', $request->id)->sole();
    expect(bin2hex((string) stream_get_contents($stored->token_sha256)))->toBe(hash('sha256', tokenOf($request->signing_url)));
    $everything = (string) json_encode([DB::table('api_idempotency_records')->get(), DB::table('audit_events')->get(),
        DB::table('application_signing_requests')->get(['external_reference', 'return_url', 'signer_email_sealed'])]);
    expect($everything)->not->toContain(tokenOf($request->signing_url))->not->toContain(SIGNER)->not->toContain('sigiloso');

    $got = conforms(api('GET', "signing-requests/{$request->id}", $this->token)->assertOk(), 'SigningRequest');
    expect($got->status)->toBe('awaiting_signer');
    $link = conforms(api('POST', "signing-requests/{$request->id}/signing-url", $this->token)->assertCreated(), 'SigningUrl');
    expect(tokenOf($link->signing_url))->not->toBe(tokenOf($request->signing_url))
        ->and($link->expires_at)->toBe($request->expires_at)
        ->and(DB::table('signing_invitations')->where('request_id', $request->id)->whereNull('revoked_at')->count())->toBe(1)
        ->and(DB::table('signing_invitations')->where('request_id', $request->id)->count())->toBe(2)
        ->and(DB::table('signing_usage')->count())->toBe(1);

    $cancelled = conforms(api('POST', "signing-requests/{$request->id}/cancel", $this->token)->assertOk(), 'SigningRequest');
    expect($cancelled->status)->toBe('cancelled')->and($cancelled->cancelled_at)->not->toBeNull();
    expect(conforms(api('POST', "signing-requests/{$request->id}/cancel", $this->token)->assertOk(), 'SigningRequest'))->toEqual($cancelled);
    refused(api('POST', "signing-requests/{$request->id}/signing-url", $this->token), 409, 'CONFLICT');
    expect(DB::table('signing_invitations')->where('request_id', $request->id)->whereNull('revoked_at')->count())->toBe(0)
        ->and(DB::table('signing_usage')->sole()->state)->toBe('released');
    $events = DB::table('audit_events')->where('target_type', 'signing_request')->orderBy('id')->get();
    expect($events->pluck('event_type')->sort()->values()->all())->toBe(['signing_request.cancelled', 'signing_request.created', 'signing_request.link_issued'])
        ->and($events->pluck('actor_type')->unique()->values()->all())->toBe(['application'])
        ->and($events->pluck('actor_id')->unique()->values()->all())->toBe([$this->application]);
});

it('keeps each application to its own documents and requests, and answers "not found" for everything else', function (): void {
    $mine = document($this->token);
    $request = requested($this->token, $mine->latest_version->id);

    $sibling = Developers::application($this->context, 'Sistema B');
    $siblingToken = Developers::credential($this->context, $sibling, Scope::cases())->reveal();
    $stranger = Developers::context('outra@example.test');
    $strangerToken = Developers::credential($stranger, Developers::application($stranger), Scope::cases())->reveal();
    // A document the owner uploaded in the App belongs to the person, not to any of their applications.
    $personal = app(DocumentIntake::class)->createDocument(new Actor($this->context->tenantId, $this->context->userId), Streams::of(pdfBytes('pessoal')), 'pessoal.pdf');

    foreach ([$siblingToken, $strangerToken] as $other) {
        refused(api('GET', "documents/{$mine->id}", $other), 404, 'NOT_FOUND');
        refused(upload($other, apiKey('intruso'), pdfBytes('x'), "/api/v1/documents/{$mine->id}/versions"), 404, 'NOT_FOUND');
        refused(ask($other, apiKey('intruso'), $mine->latest_version->id), 404, 'NOT_FOUND');
        refused(api('GET', "signing-requests/{$request->id}", $other), 404, 'NOT_FOUND');
        refused(api('POST', "signing-requests/{$request->id}/cancel", $other), 404, 'NOT_FOUND');
        refused(api('POST', "signing-requests/{$request->id}/signing-url", $other), 404, 'NOT_FOUND');
    }
    refused(api('GET', "documents/{$personal->documentId}", $this->token), 404, 'NOT_FOUND');
    refused(upload($this->token, apiKey('pessoal'), pdfBytes('y'), "/api/v1/documents/{$personal->documentId}/versions"), 404, 'NOT_FOUND');
    refused(ask($this->token, apiKey('pessoal'), $personal->version->id), 404, 'NOT_FOUND');
    // Keys are separate per application: the same key makes its own document.
    expect(conforms(upload($siblingToken, apiKey('base'), pdfBytes())->assertCreated(), 'Document')->id)->not->toBe($mine->id);
    expect(DB::table('application_documents')->count())->toBe(2)->and(DB::table('signing_requests')->count())->toBe(1);
});

it('lets a credential do only what its scopes say', function (): void {
    $mine = document($this->token);
    $request = requested($this->token, $mine->latest_version->id);
    $reader = Developers::credential($this->context, $this->application, [Scope::DocumentsRead, Scope::RequestsRead], label: 'Leitura')->reveal();

    api('GET', "documents/{$mine->id}", $reader)->assertOk();
    api('GET', "signing-requests/{$request->id}", $reader)->assertOk();
    refused(upload($reader, apiKey('l1'), pdfBytes()), 403, 'FORBIDDEN');
    refused(upload($reader, apiKey('l2'), pdfBytes(), "/api/v1/documents/{$mine->id}/versions"), 403, 'FORBIDDEN');
    refused(ask($reader, apiKey('l3'), $mine->latest_version->id), 403, 'FORBIDDEN');
    refused(api('POST', "signing-requests/{$request->id}/cancel", $reader), 403, 'FORBIDDEN');
    refused(api('POST', "signing-requests/{$request->id}/signing-url", $reader), 403, 'FORBIDDEN');
    // Behind the route guard, the decision of the transaction holds the scopes too.
    $credential = DB::table('application_credentials')->where('label', 'Leitura')->value('id');
    $who = new ApplicationIdentity($this->context->tenantId, $this->application, $credential);
    expect(fn () => app(SigningRequests::class)->cancel($who, $request->id))->toThrow(DomainRefused::class)
        ->and(fn () => app(DocumentIntake::class)->createDocument($who, Streams::of(pdfBytes('r')), 'r.pdf'))->toThrow(DomainRefused::class)
        ->and(DB::table('signing_requests')->sole()->status)->toBe('awaiting_signer');
});

it('refuses a repeat after the credential was revoked, and an operation that a revocation precedes', function (): void {
    $mine = document($this->token);
    requested($this->token, $mine->latest_version->id);
    $credential = $this->issued->credential['id'];
    app(ApplicationCredentials::class)->revoke($this->context, $this->application, $credential);

    refused(ask($this->token, apiKey('pedido'), $mine->latest_version->id), 401, 'UNAUTHENTICATED');
    refused(upload($this->token, apiKey('base'), pdfBytes()), 401, 'UNAUTHENTICATED');
    // Past authentication: the decision in the transaction reads the credential again.
    expect(fn () => app(SigningRequests::class)->create(identity($this), apiKey('pedido'), ['document_version_id' => $mine->latest_version->id,
        'signer_email' => SIGNER, 'purpose_code' => 'document_signature', 'policy' => 'icpbr-pades-rb']))->toThrow(DomainRefused::class)
        ->and(fn () => app(DocumentIntake::class)->createDocument(identity($this), Streams::of(pdfBytes('z')), 'z.pdf'))->toThrow(DomainRefused::class)
        ->and(DB::table('documents')->count())->toBe(1);
});

it('makes an operation wait for a revocation in progress and then refuses it', function (): void {
    $version = document($this->token)->latest_version->id;
    $other = otherSession();
    $other->beginTransaction();
    $other->prepare("UPDATE application_credentials SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = ?")->execute([$this->issued->credential['id']]);
    $child = apiChild($this, 'create', apiKey('corrida'), $version);
    apiWaiters(1);
    $other->commit();

    expect($child->line())->toBe('ok forbidden')->and(DB::table('signing_requests')->count())->toBe(0);
});

it('creates one request for 32 concurrent calls with one key', function (): void {
    $version = document($this->token)->latest_version->id;
    DB::select('SELECT pg_advisory_lock(7301)');
    $children = [];
    for ($i = 0; $i < 32; $i++) {
        $children[] = apiChild($this, 'create', apiKey('simultanea'), $version, ['SIGNPORT_TEST_BARRIER' => '7301']);
    }
    apiWaiters(32);
    DB::select('SELECT pg_advisory_unlock(7301)');
    $answers = array_count_values(array_map(fn (Child $child): string => $child->line(), $children));

    expect($answers['ok created'] ?? 0)->toBe(1)
        ->and(array_diff(array_keys($answers), ['ok created', 'ok replayed', 'ok conflict']))->toBe([])
        ->and(DB::table('signing_requests')->count())->toBe(1)
        ->and(DB::table('signing_invitations')->count())->toBe(1)
        ->and(DB::table('signing_usage')->count())->toBe(1)
        ->and(DB::table('api_idempotency_records')->where('operation', 'signing_requests.create')->count())->toBe(1);
});

it('answers at once, with a conflict, while the first call with a key is still running', function (): void {
    $version = document($this->token)->latest_version->id;
    $other = otherSession();
    $other->beginTransaction();
    $lock = implode('|', ['api-idempotency', $this->context->tenantId, $this->application, 'signing_requests.create', apiKey('ocupada')]);
    $other->prepare('SELECT pg_advisory_xact_lock(hashtextextended(?, 0))')->execute([$lock]);
    $started = hrtime(true);

    refused(ask($this->token, apiKey('ocupada'), $version), 409, 'CONFLICT');
    expect(hrtime(true) - $started)->toBeLessThan(1_500_000_000)->and(DB::table('signing_requests')->count())->toBe(0);
    $other->rollBack();
    ask($this->token, apiKey('ocupada'), $version)->assertCreated();
});

it('leaves nothing when the process dies before the commit, and repeats without the link when the answer is lost after it', function (): void {
    $version = document($this->token)->latest_version->id;
    $crashed = apiChild($this, 'crash', apiKey('queda'), $version);
    expect($crashed->line())->toBe('ok dying')->and($crashed->wait())->toBe(128 + SIGKILL)
        ->and(DB::table('signing_requests')->count())->toBe(0)
        ->and(DB::table('signing_usage')->count())->toBe(0)
        ->and(DB::table('api_idempotency_records')->where('operation', 'signing_requests.create')->count())->toBe(0);

    // Committed, and the caller never saw the answer.
    $lost = apiChild($this, 'create', apiKey('queda'), $version);
    expect($lost->line())->toBe('ok created');
    $repeat = conforms(ask($this->token, apiKey('queda'), $version, ['signer_email' => 'signer@example.test'])->assertOk(), 'SigningRequestReplay');
    expect(DB::table('signing_requests')->count())->toBe(1);
    // The way back to a link: an explicit new one.
    conforms(api('POST', "signing-requests/{$repeat->id}/signing-url", $this->token)->assertCreated(), 'SigningUrl');
});

it('lets a key be used again after its window', function (): void {
    $version = document($this->token)->latest_version->id;
    $first = requested($this->token, $version, 'janela');
    DB::update("UPDATE api_idempotency_records SET expires_at = clock_timestamp() - interval '1 second'");

    expect(requested($this->token, $version, 'janela')->id)->not->toBe($first->id);
});

it('serializes two new links and leaves one usable', function (): void {
    $version = document($this->token)->latest_version->id;
    $request = requested($this->token, $version);
    $other = otherSession();
    $other->beginTransaction();
    $other->prepare('SELECT 1 FROM signing_requests WHERE id = ? FOR NO KEY UPDATE')->execute([$request->id]);
    $children = [apiChild($this, 'url', apiKey('l'), $request->id), apiChild($this, 'url', apiKey('l'), $request->id)];
    apiWaiters(2);
    $other->commit();

    expect(array_map(fn (Child $child): string => $child->line(), $children))->toBe(['ok issued', 'ok issued'])
        ->and(DB::table('signing_invitations')->count())->toBe(3)
        ->and(DB::table('signing_invitations')->whereNull('revoked_at')->count())->toBe(1);
});

it('reads expiry from the clock: no new link, no cancellation, no claim and no use counted', function (): void {
    $version = document($this->token)->latest_version->id;
    $request = requested($this->token, $version);
    expect(app(Entitlements::class)->usage($this->context->tenantId))->toBe(1);
    age($request->id);

    expect(conforms(api('GET', "signing-requests/{$request->id}", $this->token)->assertOk(), 'SigningRequest')->status)->toBe('expired');
    refused(api('POST', "signing-requests/{$request->id}/signing-url", $this->token), 409, 'CONFLICT');
    refused(api('POST', "signing-requests/{$request->id}/cancel", $this->token), 409, 'CONFLICT');
    expect(app(Entitlements::class)->usage($this->context->tenantId))->toBe(0)
        ->and(fn () => DB::transaction(fn () => DB::update(
            "UPDATE signing_requests SET status = 'open', signer_membership_id = (SELECT id FROM tenant_memberships WHERE tenant_id = ? LIMIT 1) WHERE id = ?",
            [$this->context->tenantId, $request->id])))->toThrow(QueryException::class, 'an expired invitation is not claimed');
});

it('decides between cancellation and expiry under the row lock, by the clock after the wait', function (): void {
    $version = document($this->token)->latest_version->id;
    $request = requested($this->token, $version);
    age($request->id, '1 second');
    $other = otherSession();
    $other->beginTransaction();
    $other->prepare('SELECT 1 FROM signing_requests WHERE id = ? FOR NO KEY UPDATE')->execute([$request->id]);
    $child = apiChild($this, 'cancel', apiKey('c'), $request->id);
    apiWaiters(1);
    DB::select('SELECT pg_sleep(1.1)');
    $other->commit();

    expect($child->line())->toBe('ok conflict')->and(DB::table('signing_requests')->sole()->status)->toBe('awaiting_signer');
});

it('binds a signer once, and only by opening the request, in the database itself', function (): void {
    $version = document($this->token)->latest_version->id;
    $request = requested($this->token, $version);
    $member = DB::table('tenant_memberships')->where('tenant_id', $this->context->tenantId)->value('id');
    $change = fn (string $set, array $with = []) => fn () => DB::transaction(fn () => DB::update("UPDATE signing_requests SET $set WHERE id = ?", [...$with, $request->id]));

    expect($change('signer_membership_id = ?', [$member]))->toThrow(QueryException::class, 'bound only by opening')
        ->and($change("status = 'open'"))->toThrow(QueryException::class)
        ->and($change("status = 'closed', signer_membership_id = ?", [$member]))->toThrow(QueryException::class, 'forbidden signing request transition');
    $change("status = 'open', signer_membership_id = ?", [$member])();
    $second = DB::table('tenant_memberships')->insertGetId(['tenant_id' => $this->context->tenantId, 'role' => 'signer', 'status' => 'active',
        'user_id' => DB::table('users')->insertGetId(['email' => 'segundo@example.test', 'password' => 'x', 'display_name' => 'Segundo', 'status' => 'active'])]);
    expect($change('signer_membership_id = ?', [$second]))->toThrow(QueryException::class, 'is set once')
        ->and($change("status = 'awaiting_signer'"))->toThrow(QueryException::class, 'forbidden signing request transition');
    // Once opened, the public status says where the signing is, and a new link is refused.
    expect(conforms(api('GET', "signing-requests/{$request->id}", $this->token)->assertOk(), 'SigningRequest')->status)->toBe('awaiting_certificate');
    refused(api('POST', "signing-requests/{$request->id}/signing-url", $this->token), 409, 'CONFLICT');
});

it('refuses a request for an archived document', function (): void {
    $mine = document($this->token);
    DB::update('UPDATE documents SET archived_at = clock_timestamp() WHERE id = ?', [$mine->id]);

    refused(ask($this->token, apiKey('arquivado'), $mine->latest_version->id), 409, 'CONFLICT');
    expect(DB::table('signing_requests')->count())->toBe(0);

    // Archived after the request exists (a document is archived once and for good).
    $later = document($this->token, 'depois', 'depois');
    $request = requested($this->token, $later->latest_version->id);
    DB::update('UPDATE documents SET archived_at = clock_timestamp() WHERE id = ?', [$later->id]);
    refused(api('POST', "signing-requests/{$request->id}/signing-url", $this->token), 409, 'CONFLICT');
});

it('accepts every value the contract accepts, whatever it spells, and refuses text that is not UTF-8', function (): void {
    $label = 'signer_email #t= sp_sandbox_';
    DB::insert('INSERT INTO document_type_labels (tenant_id, label) VALUES (?, ?)', [$this->context->tenantId, $label]);
    $mine = conforms(upload($this->token, apiKey('rotulo'), pdfBytes(), '/api/v1/documents?type_label='.rawurlencode($label))->assertCreated(), 'Document');
    foreach (['signer_email', 'signing_url', 'sp_sandbox_42', 'token'] as $i => $reference) {
        requested($this->token, $mine->latest_version->id, "ref$i", ['external_reference' => $reference]);
    }
    refused(upload($this->token, apiKey('nome'), pdfBytes(), headers: ['X-File-Name' => '%FF.pdf']), 422, 'VALIDATION_FAILED');
    refused(upload($this->token, apiKey('tipo8'), pdfBytes(), '/api/v1/documents?type_label=%FF'), 422, 'VALIDATION_FAILED');
    expect(DB::table('documents')->count())->toBe(1);
});

it('never moves or removes the link of an application to a document, nor reopens a settled use', function (): void {
    $version = document($this->token)->latest_version->id;
    $request = requested($this->token, $version);
    api('POST', "signing-requests/{$request->id}/cancel", $this->token)->assertOk();
    foreach ([
        'UPDATE application_documents SET created_at = clock_timestamp()', 'DELETE FROM application_documents',
        "UPDATE signing_usage SET state = 'reserved', settled_at = NULL", 'DELETE FROM signing_usage',
    ] as $statement) {
        expect(fn () => DB::transaction(fn () => DB::statement($statement)))->toThrow(QueryException::class);
    }
});

it('leaves no partial document when the link to the application fails', function (): void {
    DB::unprepared("CREATE OR REPLACE FUNCTION test_refuse_link() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN RAISE EXCEPTION 'synthetic link failure'; END \$\$;
        CREATE TRIGGER test_refuse_link BEFORE INSERT ON application_documents FOR EACH ROW EXECUTE FUNCTION test_refuse_link();");
    refused(upload($this->token, apiKey('falha'), pdfBytes()), 500, 'INTERNAL_ERROR');
    $files = array_filter($this->hub->snapshot(), fn (string $content): bool => str_starts_with($content, '%PDF'));
    expect(DB::table('documents')->count())->toBe(0)->and(DB::table('document_versions')->count())->toBe(0)
        ->and(DB::table('api_idempotency_records')->count())->toBe(0)->and($files)->toBe([]);

    DB::unprepared('DROP TRIGGER test_refuse_link ON application_documents');
    upload($this->token, apiKey('falha'), pdfBytes())->assertCreated();
});

it('refuses what is not the contract, before creating anything', function (): void {
    $mine = document($this->token);
    $version = $mine->latest_version->id;
    foreach ([
        ['signer_email' => 'sem-arroba'], ['purpose_code' => 'outro'], ['policy' => 'outra'], ['expires_in_seconds' => 60],
        ['external_reference' => 'com espaço'], ['return_url' => 'https://erp.example.test/retorno/'], ['return_url' => 'https://evil.example.test/'],
        ['tenant_id' => $this->context->tenantId],
    ] as $i => $fields) {
        refused(ask($this->token, apiKey("ruim$i"), $version, $fields), 422, 'VALIDATION_FAILED');
    }
    refused(Developers::call('POST', '/api/v1/documents', $this->token, body: pdfBytes(), contentType: 'application/pdf'), 422, 'VALIDATION_FAILED');
    refused(upload($this->token, 'curta', pdfBytes()), 422, 'VALIDATION_FAILED');
    refused(upload($this->token, apiKey('txt'), 'not a pdf at all'), 422, 'VALIDATION_FAILED');
    refused(upload($this->token, apiKey('vazio'), ''), 422, 'VALIDATION_FAILED');
    refused(upload($this->token, apiKey('tipo'), pdfBytes(), '/api/v1/documents?type_label=inexistente'), 422, 'VALIDATION_FAILED');
    refused(Developers::call('POST', '/api/v1/documents', $this->token, ['Idempotency-Key' => apiKey('mp')], body: 'x', contentType: 'multipart/form-data; boundary=x'), 422, 'VALIDATION_FAILED');
    // The upload limit is of the two upload routes only.
    refused(Developers::call('POST', '/api/v1/signing-requests', $this->token, ['Idempotency-Key' => apiKey('grande')], body: str_repeat(' ', 70_000), contentType: 'application/json'), 413, 'PAYLOAD_TOO_LARGE');
    config()->set('signport.max_document_bytes', 100_000);
    upload($this->token, apiKey('medio'), pdfBytes(str_repeat('a', 80_000)))->assertCreated();
    refused(upload($this->token, apiKey('enorme'), pdfBytes(str_repeat('a', 100_000))), 413, 'PAYLOAD_TOO_LARGE');
    expect(DB::table('signing_requests')->count())->toBe(0)->and(DB::table('documents')->count())->toBe(2);
});

it('refuses new requests without a configured deployment, or a provider in Cloud, and counts each request once', function (): void {
    $version = document($this->token)->latest_version->id;
    foreach ([null, '', 'saas'] as $i => $deployment) {
        config()->set('signport.deployment', $deployment);
        refused(ask($this->token, apiKey("impl$i"), $version), 503, 'SERVICE_UNAVAILABLE');
    }
    config()->set('signport.deployment', 'cloud');
    refused(ask($this->token, apiKey('nuvem'), $version), 503, 'SERVICE_UNAVAILABLE');
    expect(DB::table('signing_requests')->count())->toBe(0)->and(DB::table('deployment_record')->count())->toBe(0);

    config()->set('signport.entitlement_provider', 'development');
    config()->set('signport.development_entitlement_credits', 1);
    requested($this->token, $version, 'credito');
    ask($this->token, apiKey('credito'), $version)->assertOk(); // a repeat needs no credit
    refused(ask($this->token, apiKey('semcredito'), $version), 503, 'SERVICE_UNAVAILABLE');
    expect(app(Entitlements::class)->usage($this->context->tenantId))->toBe(1)->and(DB::table('signing_requests')->count())->toBe(1);

    // The deployment is recorded once; another one does not serve.
    config()->set('signport.deployment', 'self_hosted');
    refused(ask($this->token, apiKey('troca'), $version), 503, 'SERVICE_UNAVAILABLE');
});

it('does not limit a self-hosted installation', function (): void {
    config()->set('signport.development_entitlement_credits', 0);
    $version = document($this->token)->latest_version->id;
    requested($this->token, $version, 'um');
    requested($this->token, $version, 'dois');

    expect(app(Entitlements::class)->usage($this->context->tenantId))->toBe(2);
});

it('shows an honest page at the signing link and reads nothing', function (): void {
    $version = document($this->token)->latest_version->id;
    $request = requested($this->token, $version);
    DB::enableQueryLog();
    DB::flushQueryLog();
    $response = test()->get(Hub::ORIGIN."/sign/{$request->id}");

    $response->assertOk()->assertHeader('Referrer-Policy', 'no-referrer');
    expect($response->getContent())->toContain('ainda não está disponível')->not->toContain('<script')->not->toContain(SIGNER)
        ->and($response->headers->get('Content-Security-Policy'))->toStartWith("default-src 'none'")
        ->and(DB::getQueryLog())->toBe([])
        ->and($response->headers->getCookies())->toBe([])
        ->and(DB::table('signing_invitations')->whereNull('claimed_at')->whereNull('revoked_at')->count())->toBe(1);
});
