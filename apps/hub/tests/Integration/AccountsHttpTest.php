<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Accounts\Workspaces;
use App\Domain\Applications\DeveloperAccess;
use App\Http\Middleware\HandleInertiaRequests;
use App\Infrastructure\Outbox\Outbox;
use App\Infrastructure\Outbox\OutboxWorker;
use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Tests\Support\Developers;
use Tests\Support\Hub;

/** MVP-1 over HTTP, on a real PostgreSQL: accounts, sessions per surface, tokens, the outbox. Synthetic data only. */
final class Browser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

const WEB_PASSWORD = 'synthetic correct horse battery';
const CONSOLE_ORIGIN = Hub::ORIGIN; // single-domain profile: the Console is under /console

beforeEach(function (): void {
    // A dev server running on this machine must not change what the tests see.
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    Hub::fresh();
    config()->set('signport.registration', 'open');
    config()->set('signport.development_notice', true);
    config()->set('mail.default', 'array');
    Mail::forgetMailers();
    Browser::$cookies = [];
    Browser::$csrf = null;
});

/** One request of a browser: the cookies it holds, the token its page script would send. */
function web(string $method, string $path, array $form = [], array $headers = [], ?string $host = null): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $server = ['HTTP_X_INERTIA' => 'true', 'HTTP_ACCEPT' => 'text/html, application/xhtml+xml',
        'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? ''];
    if (Browser::$csrf !== null) {
        $server['HTTP_X_XSRF_TOKEN'] = Browser::$csrf;
    }
    foreach ($headers as $name => $value) {
        $server['HTTP_'.strtoupper(str_replace('-', '_', $name))] = $value;
    }
    $url = ($host !== null ? "https://$host" : Hub::ORIGIN).$path;
    $response = test()->call($method, $url, $form, Browser::$cookies, [], $server);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            Browser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            Browser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function page(TestResponse $response): array
{
    expect($response->headers->get('X-Inertia'))->toBe('true');

    return (array) json_decode((string) $response->getContent(), true, 32, JSON_THROW_ON_ERROR);
}

/** The first request of a page: gets the token a script would read from the cookie. */
function open(string $path): array
{
    return page(web('GET', $path));
}

function registerUser(string $email = 'ana@example.test', string $name = 'Ana Teste'): void
{
    open('/cadastro');
    web('POST', '/cadastro', ['name' => $name, 'email' => $email, 'password' => WEB_PASSWORD, 'password_confirmation' => WEB_PASSWORD])->assertOk();
}

/** Delivers the outbox and returns the token of the last message sent. */
function deliveredToken(): string
{
    expect(app(OutboxWorker::class)->runOnce()['failed'])->toBe(0);
    $messages = Mail::mailer('array')->getSymfonyTransport()->messages();
    preg_match('~#token=([A-Za-z0-9_-]{43})~', quoted_printable_decode($messages->last()->getOriginalMessage()->toString()), $found);

    return $found[1];
}

function verifiedUser(string $email = 'ana@example.test'): void
{
    registerUser($email);
    $token = deliveredToken();
    open('/verificar-email');
    web('POST', '/verificar-email', ['token' => $token, 'password' => WEB_PASSWORD])->assertOk();
}

function signInWeb(string $email = 'ana@example.test', string $password = WEB_PASSWORD, string $prefix = ''): TestResponse
{
    open("$prefix/entrar");

    return web('POST', "$prefix/entrar", ['email' => $email, 'password' => $password]);
}

it('keeps registration closed unless the installation opens it', function (): void {
    config()->set('signport.registration', 'closed');
    open('/cadastro');
    $page = page(web('POST', '/cadastro', ['name' => 'Ana', 'email' => 'ana@example.test', 'password' => WEB_PASSWORD, 'password_confirmation' => WEB_PASSWORD]));
    expect($page['props']['kind'])->toBe('closed')
        ->and(DB::table('users')->count())->toBe(0);
});

it('registers pending, provisions nothing before the address is verified, and then provisions one personal workspace', function (): void {
    registerUser();
    $user = DB::table('users')->where('email', 'ana@example.test')->first();
    expect($user->status)->toBe('pending')
        ->and(DB::table('tenant_memberships')->count())->toBe(0)
        ->and(DB::table('tenants')->where('kind', 'personal')->count())->toBe(0)
        ->and(DB::table('account_tokens')->count())->toBe(0); // the token is made when the message is sent
    $token = deliveredToken();
    // Opening the link changes nothing: a mail scanner that follows it does not verify the address.
    open('/verificar-email');
    expect(DB::table('users')->where('id', $user->id)->value('status'))->toBe('pending');
    $kind = page(web('POST', '/verificar-email', ['token' => $token, 'password' => WEB_PASSWORD]))['props']['kind'];
    expect($kind)->toBe('verified')
        ->and(DB::table('users')->where('id', $user->id)->value('status'))->toBe('active')
        ->and(DB::table('tenants')->where('owner_user_id', $user->id)->where('kind', 'personal')->count())->toBe(1);
    $membership = DB::table('tenant_memberships')->where('user_id', $user->id)->first();
    expect($membership->role)->toBe('admin')->and($membership->developer_access)->toBeFalse();
    expect(DB::table('document_type_labels')->where('tenant_id', $membership->tenant_id)->pluck('label')->all())->toBe(['Documento']);
});

it('spends a verification token once', function (): void {
    registerUser();
    $token = deliveredToken();
    open('/verificar-email');
    expect(page(web('POST', '/verificar-email', ['token' => $token, 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verified');
    expect(page(web('POST', '/verificar-email', ['token' => $token, 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verify-invalid')
        ->and(DB::table('tenants')->where('kind', 'personal')->count())->toBe(1);
});

it('refuses an expired token and a token of another purpose', function (): void {
    registerUser();
    $user = DB::table('users')->first();
    DB::insert("INSERT INTO account_tokens (user_id, purpose, token_hash, created_at, expires_at) VALUES (?, 'email_verification', decode(?, 'hex'), now() - interval '2 hours', now() - interval '1 hour')", [$user->id, hash('sha256', str_repeat('a', 43))]);
    open('/verificar-email');
    expect(page(web('POST', '/verificar-email', ['token' => str_repeat('a', 43), 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verify-invalid')
        ->and(DB::table('users')->where('id', $user->id)->value('status'))->toBe('pending');
    // A verification token is no reset token.
    $token = deliveredToken();
    open('/redefinir-senha');
    web('POST', '/redefinir-senha', ['token' => $token, 'password' => WEB_PASSWORD.'x', 'password_confirmation' => WEB_PASSWORD.'x']);
    expect(DB::table('users')->where('id', $user->id)->value('status'))->toBe('pending');
});

it('answers the same for a new, a known and a pending address', function (): void {
    verifiedUser('known@example.test');
    $users = DB::table('users')->count();
    $answer = static function (string $email): array {
        open('/cadastro');
        $page = page(web('POST', '/cadastro', ['name' => 'Outra', 'email' => $email, 'password' => WEB_PASSWORD.'z', 'password_confirmation' => WEB_PASSWORD.'z']));

        return [$page['component'], $page['props']['kind']];
    };
    $new = $answer('new@example.test');
    $known = $answer('known@example.test');
    expect($known)->toBe($new)->and(DB::table('users')->count())->toBe($users + 1);
    // And the active account is not touched: its password is still the old one.
    expect(signInWeb('known@example.test')->headers->get('Location'))->not->toBeNull();
});

it('does not tell a wrong password from an unknown address or an unverified account', function (): void {
    verifiedUser('ana@example.test');
    registerUser('pending@example.test', 'Pendente');
    $answers = [];
    foreach ([['ana@example.test', 'wrong password!!'], ['nobody@example.test', WEB_PASSWORD], ['pending@example.test', WEB_PASSWORD]] as [$email, $password]) {
        Browser::$cookies = [];
        Browser::$csrf = null;
        $response = signInWeb($email, $password);
        $answers[] = [$response->getStatusCode(), page($response)['component'], page($response)['props']['failed'] ?? null];
    }
    expect($answers[1])->toBe($answers[0])->and($answers[2])->toBe($answers[0])->and($answers[0][2])->toBeTrue();
});

it('signs in with a new session and keeps the old one useless', function (): void {
    verifiedUser();
    open('/entrar');
    $before = Browser::$cookies['signport_session'];
    $response = web('POST', '/entrar', ['email' => 'ana@example.test', 'password' => WEB_PASSWORD]);
    expect($response->getStatusCode())->toBe(303)->and(rtrim((string) $response->headers->get('Location'), '/'))->toBe(Hub::ORIGIN)
        ->and(Browser::$cookies['signport_session'])->not->toBe($before);
    // The page before the sign-in cannot be replayed to act as the user.
    Browser::$cookies = ['signport_session' => $before];
    expect(web('GET', '/')->getStatusCode())->toBe(303);
});

it('serves the home page to a signed-in user and sends a visitor to the sign-in page', function (): void {
    // The start page lists documents, which exist only in an initialized installation (it fails closed otherwise).
    Hub::must('signport:installation:init');
    verifiedUser();
    expect(web('GET', '/')->headers->get('Location'))->toBe(Hub::ORIGIN.'/entrar');
    signInWeb();
    $page = page(web('GET', '/'));
    expect($page['component'])->toBe('app/home')
        ->and($page['props']['auth']['user'])->toBe(['name' => 'Ana Teste', 'email' => 'ana@example.test'])
        ->and($page['props']['workspace']['name'])->toBe('Espaço pessoal')
        ->and($page['props']['development'])->toBeTrue();
});

it('sends a page left open past its session to sign-in, without executing what it asked for', function (): void {
    verifiedUser();
    signInWeb();
    Browser::$cookies = [];
    Browser::$csrf = 'token of the expired session';
    $response = web('PUT', '/configuracoes/perfil', ['name' => 'Outro']);
    expect($response->getStatusCode())->toBe(303)->and($response->headers->get('Location'))->toEndWith('/entrar')
        ->and(DB::table('users')->value('display_name'))->not->toBe('Outro');
});

it('requires the CSRF token on every state change', function (): void {
    verifiedUser();
    signInWeb();
    Browser::$csrf = null;
    web('PUT', '/configuracoes/perfil', ['name' => 'Outro'])->assertStatus(403);
    Browser::$csrf = 'forged';
    web('POST', '/sair')->assertStatus(403);
    expect(DB::table('users')->value('display_name'))->toBe('Ana Teste');
});

it('answers only on the host of its surface', function (): void {
    web('GET', '/entrar', host: 'evil.example.test')->assertNotFound();
    web('GET', '/', host: 'hub.example.test.evil.test')->assertNotFound();
});

it('never lets a session of one surface act on the other', function (): void {
    verifiedUser();
    signInWeb();
    // The same cookie value under the Console's cookie name: the session belongs to the App.
    Browser::$cookies = ['signport_console_session' => Browser::$cookies['signport_session']];
    expect(web('GET', '/console/')->headers->get('Location'))->toBe(Hub::ORIGIN.'/console/entrar');
    // And the other way round.
    Browser::$cookies = [];
    signInWeb(prefix: '/console');
    $consoleSession = Browser::$cookies['signport_console_session'];
    Browser::$cookies = ['signport_session' => $consoleSession];
    expect(web('GET', '/')->headers->get('Location'))->toBe(Hub::ORIGIN.'/entrar');
});

it('refuses a session id of the other surface even inside a validly encrypted cookie', function (): void {
    verifiedUser();
    signInWeb();
    $key = app('encrypter')->getKey();
    $id = CookieValuePrefix::remove(app('encrypter')->decrypt(Browser::$cookies['signport_session'], false));
    // What a stolen id would look like if its owner could also encrypt: the cookie name is bound into the value.
    $forged = app('encrypter')->encrypt(CookieValuePrefix::create('signport_console_session', $key).$id, false);
    Browser::$cookies = ['signport_console_session' => $forged];
    expect(web('GET', '/console/')->headers->get('Location'))->toBe(Hub::ORIGIN.'/console/entrar');
});

it('refuses a verification token for an account that is not pending, so a suspended user is not reactivated', function (): void {
    registerUser();
    $token = deliveredToken();
    DB::update("UPDATE users SET status = 'suspended'");
    open('/verificar-email');
    expect(page(web('POST', '/verificar-email', ['token' => $token, 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verify-invalid')
        ->and(DB::selectOne('SELECT status FROM users')->status)->toBe('suspended')
        ->and(DB::table('tenants')->where('kind', 'personal')->count())->toBe(0);
});

it('does not sign in a suspended user, even with the right password', function (): void {
    verifiedUser();
    DB::update("UPDATE users SET status = 'suspended'");
    $response = signInWeb();
    expect(page($response)['props']['failed'] ?? null)->toBeTrue()
        ->and(web('GET', '/')->getStatusCode())->toBe(303);
});

it('ends an earlier verification or reset link when a new one is issued', function (): void {
    registerUser();
    $first = deliveredToken();
    DB::table('outbox_events')->delete(); // stands for the minute that separates two requests
    registerUser(); // the same pending address again: a new link, and the first one ends
    $second = deliveredToken();
    expect($second)->not->toBe($first);
    open('/verificar-email');
    expect(page(web('POST', '/verificar-email', ['token' => $first, 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verify-invalid');
    open('/verificar-email');
    expect(page(web('POST', '/verificar-email', ['token' => $second, 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verified');
});

it('sends the confirmation again to a pending address only, with the same answer for every address', function (): void {
    registerUser('pending@example.test', 'Pendente');
    verifiedUser('done@example.test');
    DB::table('outbox_events')->delete();
    $answer = static function (string $email): array {
        open('/reenviar-confirmacao');
        $page = page(web('POST', '/reenviar-confirmacao', ['email' => $email]));

        return [$page['component'], $page['props']['kind']];
    };
    $pending = $answer('pending@example.test');
    expect($pending)->toBe(['auth/notice', 'resend-sent'])
        ->and($answer('done@example.test'))->toBe($pending)
        ->and($answer('nobody@example.test'))->toBe($pending)
        ->and($answer("bad\0address"))->toBe($pending)
        ->and(DB::table('outbox_events')->count())->toBe(1);
    $token = deliveredToken();
    open('/verificar-email');
    expect(page(web('POST', '/verificar-email', ['token' => $token, 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verified');
});

it('limits how often one address can be asked for another confirmation', function (): void {
    config()->set('signport.account_requests_per_hour_per_address', 2);
    open('/reenviar-confirmacao');
    web('POST', '/reenviar-confirmacao', ['email' => 'x@example.test'])->assertOk();
    web('POST', '/reenviar-confirmacao', ['email' => 'x@example.test'])->assertOk();
    web('POST', '/reenviar-confirmacao', ['email' => 'x@example.test'])->assertStatus(429);
});

it('cannot be pre-empted by someone who registered the address first', function (): void {
    registerUser('victim@example.test', 'Atacante'); // the attacker chooses WEB_PASSWORD
    DB::table('outbox_events')->delete();
    $own = 'the password of the owner of the address';
    open('/cadastro');
    web('POST', '/cadastro', ['name' => 'Vítima', 'email' => 'victim@example.test', 'password' => $own, 'password_confirmation' => $own])->assertOk();
    $token = deliveredToken();
    open('/verificar-email');
    web('POST', '/verificar-email', ['token' => $token, 'password' => $own])->assertOk();
    expect(DB::selectOne('SELECT status, display_name FROM users')->display_name)->toBe('Vítima');
    Browser::$cookies = [];
    expect(page(signInWeb('victim@example.test', WEB_PASSWORD))['props']['failed'] ?? null)->toBeTrue()
        ->and(signInWeb('victim@example.test', $own)->getStatusCode())->toBe(303);
});

it('does not activate an account for a link holder who does not know its password, and keeps the link', function (): void {
    registerUser();
    $token = deliveredToken();
    open('/verificar-email');
    $page = page(web('POST', '/verificar-email', ['token' => $token, 'password' => 'not the chosen password']));
    expect($page['props']['errors'] ?? [])->toHaveKey('password')
        ->and(DB::selectOne('SELECT status FROM users')->status)->toBe('pending')
        ->and(page(web('POST', '/verificar-email', ['token' => $token, 'password' => WEB_PASSWORD]))['props']['kind'])->toBe('verified');
});

it('ends the sessions of the signer routes too, after sign out everywhere', function (): void {
    verifiedUser();
    signInWeb();
    $stolen = Browser::$cookies;
    $attempt = '/attempts/00000000-0000-7000-8000-000000000000';
    expect(web('GET', $attempt)->getStatusCode())->not->toBe(401);
    Browser::$cookies = [];
    Browser::$csrf = null;
    signInWeb();
    web('POST', '/sair/todos')->assertStatus(303);
    Browser::$cookies = $stolen;
    expect(web('GET', $attempt)->getStatusCode())->toBe(401);
});

it('counts every spelling of an address against one sign-in budget', function (): void {
    foreach (['a@example.test', ' a@example.test', 'A@Example.test', "a@example.test\n", "\ta@example.test"] as $spelling) {
        Browser::$cookies = [];
        Browser::$csrf = null;
        signInWeb($spelling, 'wrong password!!')->assertOk();
    }
    Browser::$cookies = [];
    Browser::$csrf = null;
    signInWeb('a@example.test ', 'wrong password!!')->assertStatus(429);
});

it('refuses an expired reset link', function (): void {
    verifiedUser();
    $token = str_repeat('e', 43);
    // The times of a token cannot be changed (trigger), so one that is already past is inserted.
    DB::insert("INSERT INTO account_tokens (user_id, purpose, token_hash, created_at, expires_at)
        SELECT id, 'password_reset', decode(?, 'hex'), now() - interval '2 hours', now() - interval '1 hour' FROM users", [hash('sha256', $token)]);
    expect(app(AccountService::class)->resetPassword($token, 'another synthetic password!'))->toBeFalse();
});

it('reports no reset for an account that is no longer active, and records none', function (): void {
    verifiedUser();
    open('/recuperar-senha');
    web('POST', '/recuperar-senha', ['email' => 'ana@example.test'])->assertOk();
    $token = deliveredToken();
    DB::update("UPDATE users SET status = 'suspended'");
    expect(app(AccountService::class)->resetPassword($token, 'another synthetic password!'))->toBeFalse()
        ->and(DB::table('audit_events')->where('event_type', 'account.password_reset')->count())->toBe(0);
});

it('bounds attempts to change the password', function (): void {
    verifiedUser();
    signInWeb();
    $body = ['current_password' => 'not it, no', 'password' => 'another synthetic password!', 'password_confirmation' => 'another synthetic password!'];
    foreach (range(1, 5) as $_) {
        web('PUT', '/configuracoes/senha', $body)->assertOk();
    }
    web('PUT', '/configuracoes/senha', $body)->assertStatus(429);
});

it('refuses, without an error, a password of an account whose hash predates Argon2id', function (): void {
    verifiedUser();
    DB::update('UPDATE users SET password = ?', [password_hash(WEB_PASSWORD, PASSWORD_BCRYPT)]);
    expect(page(signInWeb(password: 'wrong password!!'))['props']['failed'] ?? null)->toBeTrue();
    Browser::$cookies = [];
    expect(signInWeb()->getStatusCode())->toBe(303);
});

it('answers a browser at an unknown address with a page, and everyone else with the canonical error', function (): void {
    $browser = $this->get('https://hub.example.test/nao-existe', ['Sec-Fetch-Dest' => 'document']);
    expect($browser->getStatusCode())->toBe(404)->and($browser->getContent())->toContain('Página não encontrada')->not->toContain('nao-existe')
        ->and($browser->headers->get('Content-Security-Policy'))->toContain("default-src 'none'");
    expect($this->get('https://hub.example.test/nao-existe')->json('code'))->toBe('NOT_FOUND')
        ->and($this->get('https://hub.example.test/api/v1/nao-existe', ['Sec-Fetch-Dest' => 'document'])->json('code'))->toBe('NOT_FOUND');
});

it('refuses a password beyond the byte limit before any hashing', function (): void {
    open('/cadastro');
    $long = str_repeat('a', 1025);
    $page = page(web('POST', '/cadastro', ['name' => 'Ana', 'email' => 'ana@example.test', 'password' => $long, 'password_confirmation' => $long]));
    expect($page['props']['errors'] ?? [])->toHaveKey('password')
        ->and(DB::table('users')->count())->toBe(0);
});

it('shows the Console as not active until the administrator switches developer access on', function (): void {
    verifiedUser();
    signInWeb(prefix: '/console');
    expect(page(web('GET', '/console/'))['component'])->toBe('console/activation');
    expect(DB::table('tenant_memberships')->where('developer_access', true)->count())->toBe(0);
});

it('ends every session of the user with sign out everywhere', function (): void {
    // The start page lists documents, which exist only in an initialized installation (it fails closed otherwise).
    Hub::must('signport:installation:init');
    verifiedUser();
    signInWeb();
    $first = Browser::$cookies;
    Browser::$cookies = [];
    Browser::$csrf = null;
    signInWeb();
    $second = Browser::$cookies;
    expect(page(web('GET', '/'))['component'])->toBe('app/home');
    web('POST', '/sair/todos')->assertStatus(303);
    foreach ([$first, $second] as $cookies) {
        Browser::$cookies = $cookies;
        expect(web('GET', '/')->getStatusCode())->toBe(303);
    }
});

it('recovers a password with a single-use link and ends the old sessions', function (): void {
    verifiedUser();
    signInWeb();
    $old = Browser::$cookies;
    Browser::$cookies = [];
    Browser::$csrf = null;
    open('/recuperar-senha');
    $known = page(web('POST', '/recuperar-senha', ['email' => 'ana@example.test']));
    Browser::$cookies = [];
    Browser::$csrf = null;
    open('/recuperar-senha');
    $unknown = page(web('POST', '/recuperar-senha', ['email' => 'nobody@example.test']));
    expect($unknown['props'])->toBe($known['props']);
    $token = deliveredToken();
    open('/redefinir-senha');
    $new = 'a brand new synthetic password';
    expect(page(web('POST', '/redefinir-senha', ['token' => $token, 'password' => $new, 'password_confirmation' => $new]))['props']['kind'])->toBe('reset-done');
    expect(page(web('POST', '/redefinir-senha', ['token' => $token, 'password' => $new.'2', 'password_confirmation' => $new.'2']))['props']['invalid'])->toBeTrue();
    Browser::$cookies = $old;
    expect(web('GET', '/')->getStatusCode())->toBe(303);
    Browser::$cookies = [];
    Browser::$csrf = null;
    expect(signInWeb(password: WEB_PASSWORD)->getStatusCode())->toBe(200);
    Browser::$cookies = [];
    Browser::$csrf = null;
    expect(signInWeb(password: $new)->getStatusCode())->toBe(303);
});

it('changes the password, keeps this session and ends the others', function (): void {
    verifiedUser();
    signInWeb();
    $other = Browser::$cookies;
    Browser::$cookies = [];
    Browser::$csrf = null;
    signInWeb();
    $new = 'another synthetic password!';
    $wrong = page(web('PUT', '/configuracoes/senha', ['current_password' => 'not it, no', 'password' => $new, 'password_confirmation' => $new]));
    expect($wrong['props']['errors'])->toHaveKey('current_password');
    web('PUT', '/configuracoes/senha', ['current_password' => WEB_PASSWORD, 'password' => $new, 'password_confirmation' => $new])->assertStatus(303);
    expect(page(web('GET', '/configuracoes'))['component'])->toBe('app/settings');
    Browser::$cookies = $other;
    expect(web('GET', '/')->getStatusCode())->toBe(303);
});

it('stores the password with Argon2id', function (): void {
    verifiedUser();
    expect(DB::table('users')->value('password'))->toStartWith('$argon2id$');
});

it('limits sign-in attempts per address', function (): void {
    verifiedUser();
    $last = null;
    for ($i = 0; $i < 7; $i++) {
        Browser::$cookies = [];
        Browser::$csrf = null;
        $last = signInWeb(password: 'wrong password!!');
    }
    expect($last->getStatusCode())->toBe(429);
});

it('writes audit events without addresses, names, tokens or passwords', function (): void {
    verifiedUser();
    signInWeb();
    $rows = json_encode(DB::table('audit_events')->get()->all(), JSON_THROW_ON_ERROR);
    expect($rows)->not->toContain('ana@example.test')->not->toContain('Ana Teste')->not->toContain(WEB_PASSWORD)->not->toContain('token')
        ->and(DB::table('audit_events')->whereIn('event_type', ['account.registered', 'account.email_verified', 'workspace.provisioned', 'account.login_succeeded'])->count())->toBe(4);
});

it('provisions at most one personal workspace per user, however often it is asked', function (): void {
    verifiedUser();
    $user = DB::table('users')->value('id');
    DB::transaction(function () use ($user): void {
        app(Workspaces::class)->provisionPersonal($user);
        app(Workspaces::class)->provisionPersonal($user);
    });
    expect(DB::table('tenants')->where('owner_user_id', $user)->count())->toBe(1)
        ->and(DB::table('tenant_memberships')->where('user_id', $user)->count())->toBe(1);
    expect(fn () => DB::insert("INSERT INTO tenants (name, status, kind, owner_user_id) VALUES ('x', 'active', 'personal', ?)", [$user]))->toThrow(UniqueConstraintViolationException::class);
    expect(fn () => DB::insert("INSERT INTO tenants (name, status, kind) VALUES ('x', 'active', 'personal')"))->toThrow(QueryException::class);
});

it('keeps the workspace of one user out of the lookups of another', function (): void {
    verifiedUser('ana@example.test');
    verifiedUser('bia@example.test');
    $a = DB::table('users')->where('email', 'ana@example.test')->value('id');
    $b = DB::table('users')->where('email', 'bia@example.test')->value('id');
    $workspaces = app(Workspaces::class);
    expect($workspaces->personalOf($a)['id'])->not->toBe($workspaces->personalOf($b)['id']);
});

it('delivers e-mail at least once with bounded retries and recovers from a dead worker', function (): void {
    registerUser();
    // A dead worker: the event is claimed but never delivered; once its lease runs out it is claimed again.
    $claimed = app(Outbox::class)->claim(5, 60);
    expect($claimed)->toHaveCount(1)->and(app(Outbox::class)->claim(5, 60))->toBe([]);
    DB::update("UPDATE outbox_events SET locked_until = now() - interval '1 second'");
    expect(app(OutboxWorker::class)->runOnce())->toBe(['sent' => 1, 'retried' => 0, 'failed' => 0])
        ->and(DB::table('outbox_events')->value('status'))->toBe('sent');
    // The same intent is one event.
    app(AccountService::class)->resendVerification('ana@example.test');
    expect(DB::table('outbox_events')->count())->toBe(1);
});

it('retries a failing delivery with a growing delay and gives up after the limit, with an audit event', function (): void {
    registerUser();
    config()->set('mail.default', 'smtp');
    config()->set('mail.mailers.smtp.host', '127.0.0.1');
    config()->set('mail.mailers.smtp.port', 1); // nothing listens here
    Mail::forgetMailers();
    $max = config()->integer('signport.outbox_max_attempts');
    for ($attempt = 1; $attempt <= $max; $attempt++) {
        DB::update('UPDATE outbox_events SET available_at = now() - interval \'1 second\'');
        $counts = app(OutboxWorker::class)->runOnce();
        expect($counts)->toBe($attempt < $max ? ['sent' => 0, 'retried' => 1, 'failed' => 0] : ['sent' => 0, 'retried' => 0, 'failed' => 1]);
    }
    expect(DB::table('outbox_events')->value('status'))->toBe('failed')
        ->and(DB::table('outbox_events')->value('last_error'))->toMatch('/\AE_[A-Z0-9_]+\z/')
        ->and(DB::table('audit_events')->where('event_type', 'outbox.event_failed')->count())->toBe(1);
});

it('lets only the current claim record the outcome of a delivery', function (): void {
    registerUser();
    $outbox = app(Outbox::class);
    $stale = $outbox->claim(1, 60)[0];
    DB::update("UPDATE outbox_events SET locked_until = now() - interval '1 second'");
    $current = $outbox->claim(1, 60)[0];
    $outbox->markSent($stale['id'], $stale['attempts']);
    expect($outbox->markFailure($stale['id'], 'E_STALE', $stale['attempts'], 1))->toBeFalse();
    expect(DB::table('outbox_events')->value('status'))->toBe('pending')
        ->and(DB::table('outbox_events')->value('locked_until'))->not->toBeNull();
    $outbox->markSent($current['id'], $current['attempts']);
    expect(DB::table('outbox_events')->value('status'))->toBe('sent');
});

it('sends the message only to the address of the account and never keeps the token', function (): void {
    registerUser();
    $token = deliveredToken();
    $message = Mail::mailer('array')->getSymfonyTransport()->messages()->last()->getOriginalMessage();
    expect($message->getTo()[0]->getAddress())->toBe('ana@example.test')
        ->and(DB::table('account_tokens')->whereRaw("token_hash = decode(?, 'hex')", [hash('sha256', $token)])->count())->toBe(1)
        ->and(json_encode(DB::table('outbox_events')->get()->all()))->not->toContain($token);
});

it('serves the web pages with a strict content security policy and no cache', function (): void {
    $response = web('GET', '/entrar');
    $policy = (string) $response->headers->get('Content-Security-Policy');
    expect($policy)->toContain("script-src 'self';")->toContain("style-src 'self';")->not->toContain('unsafe-eval')->not->toContain("script-src 'self' 'unsafe-inline'")
        ->and($response->headers->get('Cache-Control'))->toContain('no-store')
        ->and($response->headers->get('X-Frame-Options'))->toBe('DENY');
});

it('renders an error page, not JSON, on a web surface', function (): void {
    verifiedUser();
    signInWeb();
    Browser::$csrf = null;
    $response = web('POST', '/sair');
    expect($response->getStatusCode())->toBe(403)->and(page($response)['component'])->toBe('error');
});

/** Signs in on the Console and, when asked, switches developer access on. */
function consoleUser(bool $activate = true): void
{
    verifiedUser();
    signInWeb(prefix: '/console');
    open('/console/');
    if ($activate) {
        web('POST', '/console/developer-access')->assertRedirect();
    }
}

it('activates developer access once, audited, and opens the pages that need it', function (): void {
    Hub::must('signport:installation:init');
    consoleUser(activate: false);
    $overview = page(web('GET', '/console/'));
    expect($overview['component'])->toBe('console/activation')
        ->and($overview['props']['mayActivate'])->toBeTrue()
        ->and($overview['props']['developerAccess'])->toBeFalse();
    // Without access the application pages are not offered: a redirect to the start, never data.
    expect(web('GET', '/console/applications')->getStatusCode())->toBeIn([302, 303]);
    web('POST', '/console/applications', ['name' => 'Sem acesso'])->assertStatus(403);
    expect(DB::table('applications')->count())->toBe(0);

    web('POST', '/console/developer-access')->assertRedirect();
    web('POST', '/console/developer-access')->assertRedirect();
    expect(DB::table('audit_events')->where('event_type', 'workspace.developer_access_changed')->count())->toBe(1);
    $after = page(web('GET', '/console/'));
    expect($after['component'])->toBe('console/overview')
        ->and($after['props']['developerAccess'])->toBeTrue()
        ->and($after['props']['totals'])->toBe(['applications' => 0, 'credentials' => 0])
        ->and(page(web('GET', '/console/applications'))['component'])->toBe('console/applications/index');
});

it('does not offer developer access on the App surface', function (): void {
    consoleUser(activate: false);
    web('POST', '/developer-access')->assertStatus(404);
    expect(DB::table('tenant_memberships')->where('developer_access', true)->count())->toBe(0);
});

it('creates an application and shows the secret of a credential once, in a JSON answer nothing keeps', function (): void {
    consoleUser();
    web('POST', '/console/applications', ['name' => 'ERP da Clínica', 'description' => '', 'return_urls' => "https://erp.example.test/retorno\nhttp://inseguro.example.test/"])
        ->assertOk();
    expect(DB::table('applications')->count())->toBe(0);
    web('POST', '/console/applications', ['name' => 'ERP da Clínica', 'description' => '', 'return_urls' => 'https://erp.example.test/retorno'])->assertRedirect();
    $id = (string) DB::table('applications')->value('id');
    $show = page(web('GET', "/console/applications/$id"));
    expect($show['component'])->toBe('console/applications/show')
        ->and($show['props']['application']['return_urls'])->toBe(['https://erp.example.test/retorno'])
        ->and($show['props']['credentials'])->toBe([])
        ->and($show['props']['limits'])->toBe(['usableCredentials' => 2, 'maxUrls' => 10]);

    $created = web('POST', "/console/applications/$id/credentials", ['label' => 'Servidor', 'scopes' => ['documents:read', 'requests:write'], 'expires_in_days' => 30], ['Accept' => 'application/json']);
    $created->assertStatus(201);
    expect($created->headers->get('Cache-Control'))->toContain('no-store')->toContain('private')
        ->and($created->headers->get('X-Inertia'))->toBeNull();
    $json = (array) json_decode((string) $created->getContent(), true);
    $token = (string) $json['token'];
    expect($token)->toMatch('/\Asp_sandbox_[a-z0-9]{16}_[A-Za-z0-9_-]{43}\z/')
        ->and(array_keys($json))->toBe(['credential', 'token'])
        ->and($json['credential']['scopes'])->toBe(['documents:read', 'requests:write'])
        ->and(json_encode($json['credential']))->not->toContain(substr($token, -43));

    // Nothing the Console serves afterwards carries the secret: not the page, not the list, not the overview.
    foreach (["/console/applications/$id", '/console/applications', '/console/'] as $path) {
        expect((string) web('GET', $path)->getContent())->not->toContain(substr($token, -43));
    }
    expect(page(web('GET', "/console/applications/$id"))['props']['credentials'][0])->not->toHaveKey('token')->not->toHaveKey('secret');
    // The cURL example is the one thing that names a credential, and it names an environment variable.
    $example = page(web('GET', "/console/applications/$id"))['props']['quickStart'][0]['command'];
    expect($example)->toContain('$SIGNPORT_API_TOKEN')->not->toContain('sp_sandbox_');
    // The secret is read at a silent prompt, never typed into the command, and the command is valid in bash and zsh.
    expect($example)->toContain('read -rs SIGNPORT_API_TOKEN')->toContain('-H @-')->not->toContain("='")->not->toContain('history')
        ->not->toContain('export')->not->toContain('-H "Authorization');
    foreach (['bash', 'zsh'] as $shell) {
        // Only the shells this machine has (the CI image has no zsh).
        $binary = collect(['/bin', '/usr/bin', '/usr/local/bin', '/opt/homebrew/bin'])->map(fn (string $dir): string => "$dir/$shell")->first(fn (string $path): bool => is_executable($path));
        if ($binary === null) {
            continue;
        }
        // Every example of the page, not only the first.
        $every = implode("\n", array_column(page(web('GET', "/console/applications/$id"))['props']['quickStart'], 'command'));
        expect($every)->not->toContain('sp_sandbox_')->not->toContain('-H "Authorization');
        $process = proc_open([$binary, '-n', '-c', $every], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (is_resource($process)) {
            stream_get_contents($pipes[1]);
            $error = stream_get_contents($pipes[2]);
            expect(proc_close($process))->toBe(0, "$shell: $error");
        }
    }
    // It works against the API, with the very token that was shown.
    expect(Developers::call('GET', '/api/v1/application', $token)->getStatusCode())->toBe(200);
    // And nothing wrote it down.
    $logs = (string) @file_get_contents(storage_path('logs/laravel.log'));
    expect($logs)->not->toContain(substr($token, -43))
        ->and(json_encode(DB::table('audit_events')->get()))->not->toContain(substr($token, -43));
});

it('rotates and revokes from the Console, and keeps one tenant out of another one\'s application', function (): void {
    consoleUser();
    web('POST', '/console/applications', ['name' => 'ERP', 'description' => '', 'return_urls' => ''])->assertRedirect();
    $id = (string) DB::table('applications')->value('id');
    $first = (array) json_decode((string) web('POST', "/console/applications/$id/credentials", ['label' => 'a', 'scopes' => ['requests:read']])->getContent(), true);
    $rotated = web('POST', "/console/applications/$id/credentials/{$first['credential']['id']}/rotate", ['expires_in_days' => null]);
    $rotated->assertStatus(201);
    $second = (array) json_decode((string) $rotated->getContent(), true);
    web('POST', "/console/applications/$id/credentials/{$second['credential']['id']}/rotate", [])->assertStatus(422);
    web('POST', "/console/applications/$id/credentials", ['label' => 'c', 'scopes' => ['requests:read']])->assertStatus(422);
    web('POST', "/console/applications/$id/credentials", ['label' => 'c', 'scopes' => ['consent:write']])->assertStatus(422);
    web('POST', "/console/applications/$id/credentials/{$first['credential']['id']}/revoke")->assertRedirect();
    expect(Developers::call('GET', '/api/v1/application', $first['token'])->getStatusCode())->toBe(401)
        ->and(Developers::call('GET', '/api/v1/application', $second['token'])->getStatusCode())->toBe(200);

    // Another workspace sees nothing of it: not found, never forbidden.
    Browser::$cookies = [];
    Browser::$csrf = null;
    verifiedUser('outra@example.test');
    signInWeb('outra@example.test', prefix: '/console');
    open('/console/');
    web('POST', '/console/developer-access')->assertRedirect();
    web('GET', "/console/applications/$id")->assertStatus(404);
    web('PUT', "/console/applications/$id", ['name' => 'invasor', 'description' => '', 'return_urls' => ''])->assertStatus(404);
    web('POST', "/console/applications/$id/disable")->assertStatus(404);
    web('POST', "/console/applications/$id/credentials", ['label' => 'x', 'scopes' => ['requests:read']])->assertStatus(404);
    web('POST', "/console/applications/$id/credentials/{$second['credential']['id']}/revoke")->assertStatus(404);
    expect(DB::table('applications')->where('id', $id)->value('name'))->toBe('ERP')
        ->and(page(web('GET', '/console/applications'))['props']['applications'])->toBe([]);
});

it('requires the CSRF token on every state change of the Console, and a session for the JSON ones', function (): void {
    consoleUser();
    web('POST', '/console/applications', ['name' => 'ERP', 'description' => '', 'return_urls' => ''])->assertRedirect();
    $id = (string) DB::table('applications')->value('id');
    $token = Browser::$csrf;
    Browser::$csrf = null;
    web('POST', "/console/applications/$id/credentials", ['label' => 'a', 'scopes' => ['requests:read']])->assertStatus(403);
    Browser::$csrf = null;
    web('POST', "/console/applications/$id/disable")->assertStatus(403);
    expect(DB::table('applications')->where('id', $id)->value('status'))->toBe('active');
    expect(DB::table('application_credentials')->count())->toBe(0);
    Browser::$csrf = $token;
    Browser::$cookies = [];
    // A signed-out browser is sent to sign in, not given a JSON error that names anything.
    $out = web('POST', "/console/applications/$id/credentials", ['label' => 'a', 'scopes' => ['requests:read']]);
    expect($out->getStatusCode())->toBeIn([302, 303, 401, 403, 419])
        ->and((string) $out->getContent())->not->toContain('sp_sandbox_');
    expect(DB::table('application_credentials')->count())->toBe(0);
});

it('disables an application from the Console, which revokes its credentials', function (): void {
    consoleUser();
    web('POST', '/console/applications', ['name' => 'ERP', 'description' => '', 'return_urls' => ''])->assertRedirect();
    $id = (string) DB::table('applications')->value('id');
    $issued = (array) json_decode((string) web('POST', "/console/applications/$id/credentials", ['label' => 'a', 'scopes' => ['requests:read']])->getContent(), true);
    web('POST', "/console/applications/$id/disable")->assertRedirect();
    expect(Developers::call('GET', '/api/v1/application', $issued['token'])->getStatusCode())->toBe(401)
        ->and(page(web('GET', "/console/applications/$id"))['props']['application']['status'])->toBe('disabled');
    web('POST', "/console/applications/$id/credentials", ['label' => 'b', 'scopes' => ['requests:read']])->assertStatus(404);
});

it('limits what one person changes in the Console, per kind of change, and never the emergency revocation', function (): void {
    config()->set('signport.console_mutation_limits.application', ['attempts' => 2, 'seconds' => 3600]);
    config()->set('signport.console_mutation_limits.credential', ['attempts' => 2, 'seconds' => 3600]);
    config()->set('signport.console_mutation_limits.activate', ['attempts' => 2, 'seconds' => 3600]);
    consoleUser();
    web('POST', '/console/developer-access')->assertRedirect();
    web('POST', '/console/developer-access')->assertStatus(429);
    web('POST', '/console/applications', ['name' => 'Um', 'description' => '', 'return_urls' => ''])->assertRedirect();
    web('POST', '/console/applications', ['name' => 'Dois', 'description' => '', 'return_urls' => ''])->assertRedirect();
    $third = web('POST', '/console/applications', ['name' => 'Três', 'description' => '', 'return_urls' => '']);
    expect($third->getStatusCode())->toBe(429)->and($third->headers->get('Retry-After'))->not->toBeNull()
        ->and(DB::table('applications')->count())->toBe(2);
    $id = (string) DB::table('applications')->orderBy('created_at')->value('id');
    $a = (array) json_decode((string) web('POST', "/console/applications/$id/credentials", ['label' => 'a', 'scopes' => ['requests:read']])->getContent(), true);
    web('POST', "/console/applications/$id/credentials/{$a['credential']['id']}/rotate", [])->assertStatus(201);
    // Creating and rotating used the allowance of credentials; one more is refused ...
    web('POST', "/console/applications/$id/credentials", ['label' => 'b', 'scopes' => ['requests:read']])->assertStatus(429);
    // ... but revoking, which has its own allowance, still works at once.
    web('POST', "/console/applications/$id/credentials/{$a['credential']['id']}/revoke")->assertRedirect();
    expect(DB::table('application_credentials')->where('status', 'revoked')->count())->toBe(1);
    // Disabling an application revokes everything, so it shares the emergency allowance, not the one of editing.
    config()->set('signport.console_mutation_limits.edit', ['attempts' => 1, 'seconds' => 3600]);
    web('PUT', "/console/applications/$id", ['name' => 'Renomeada', 'description' => '', 'return_urls' => ''])->assertRedirect();
    web('PUT', "/console/applications/$id", ['name' => 'Renomeada de novo', 'description' => '', 'return_urls' => ''])->assertStatus(429);
    web('POST', "/console/applications/$id/disable")->assertRedirect();
    expect(DB::table('applications')->where('id', $id)->value('status'))->toBe('disabled');

    // Another person has an allowance of their own.
    Browser::$cookies = [];
    Browser::$csrf = null;
    verifiedUser('outra@example.test');
    signInWeb('outra@example.test', prefix: '/console');
    open('/console/');
    web('POST', '/console/developer-access')->assertRedirect();
    web('POST', '/console/applications', ['name' => 'Outra', 'description' => '', 'return_urls' => ''])->assertRedirect();
    expect(DB::table('applications')->count())->toBe(3);
});

it('never lets requests aimed elsewhere hold back the revocation of a credential', function (): void {
    consoleUser();
    $userId = (string) DB::table('users')->value('id');
    $context = app(DeveloperAccess::class)->contextOf($userId) ?? throw new LogicException('no developer access');
    $application = Developers::application($context);
    $first = Developers::credential($context, $application);
    $second = Developers::credential($context, $application, label: 'Segunda');
    config()->set('signport.console_mutation_limits.revoke', ['attempts' => 2, 'seconds' => 3600]);
    // A hijacked session uses up everything it can: unknown targets and one real credential, over and over. Made-up
    // targets share one allowance, so they are bounded however many are invented.
    $statuses = array_map(fn (): int => web('POST', "/console/applications/$application/credentials/".Str::uuid7().'/revoke')->getStatusCode(), range(1, 5));
    expect($statuses)->toBe([404, 404, 429, 429, 429]);
    web('POST', '/console/applications/'.Str::uuid7().'/disable')->assertStatus(429);
    foreach (range(1, 4) as $_) {
        web('POST', "/console/applications/$application/credentials/{$first->credential['id']}/revoke");
    }
    web('POST', "/console/applications/$application/credentials/{$first->credential['id']}/revoke")->assertStatus(429);
    web('POST', "/console/applications/$application/credentials/{$second->credential['id']}/revoke")->assertRedirect();
    expect(DB::table('application_credentials')->where('status', 'active')->count())->toBe(0);
});

it('derives the first steps from what really happened', function (): void {
    Hub::must('signport:installation:init');
    consoleUser();
    expect(page(web('GET', '/console/'))['props']['progress'])->toBe(['access' => true, 'application' => false, 'credential' => false, 'firstCall' => false]);
    web('POST', '/console/applications', ['name' => 'ERP', 'description' => '', 'return_urls' => ''])->assertRedirect();
    $id = (string) DB::table('applications')->value('id');
    expect(page(web('GET', '/console/'))['props']['progress'])->toBe(['access' => true, 'application' => true, 'credential' => false, 'firstCall' => false]);
    $issued = (array) json_decode((string) web('POST', "/console/applications/$id/credentials", ['label' => 'a', 'scopes' => ['requests:read']])->getContent(), true);
    expect(page(web('GET', '/console/'))['props']['progress'])->toBe(['access' => true, 'application' => true, 'credential' => true, 'firstCall' => false]);
    expect(Developers::call('GET', '/api/v1/application', $issued['token'])->getStatusCode())->toBe(200);
    expect(page(web('GET', '/console/'))['props']['progress'])->toBe(['access' => true, 'application' => true, 'credential' => true, 'firstCall' => true]);
});

it('lets the owner of a suspended workspace revoke credentials in the Console, and do nothing else', function (): void {
    $context = Developers::context('dono@example.test');
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    $id = $issued->credential['id'];
    $revoke = "/console/applications/$application/credentials/$id/revoke";
    DB::update("UPDATE tenants SET status = 'suspended' WHERE id = ?", [$context->tenantId]);

    // Someone else, with their own developer access, cannot touch it.
    Developers::context('outra@example.test');
    signInWeb('outra@example.test', Developers::PASSWORD, '/console');
    open('/console/');
    expect(web('POST', $revoke)->getStatusCode())->toBe(404)
        ->and(DB::table('application_credentials')->where('id', $id)->value('status'))->toBe('active');
    [Browser::$cookies, Browser::$csrf] = [[], null];

    signInWeb('dono@example.test', Developers::PASSWORD, '/console');
    $start = open('/console/');
    expect($start['component'])->toBe('console/suspended')
        ->and(array_column($start['props']['credentials'], 'id'))->toBe([$id])
        ->and((string) json_encode($start))->not->toContain(substr($issued->reveal(), -43));
    foreach (['/console/applications', "/console/applications/$application", '/console/requests'] as $path) {
        expect(web('GET', $path)->getStatusCode())->toBe(303, $path);
    }
    expect(web('POST', '/console/applications', ['name' => 'Nova'])->getStatusCode())->toBe(403)
        ->and(web('POST', "/console/applications/$application/credentials", ['label' => 'x', 'scopes' => ['documents:read']])->getStatusCode())->toBe(403)
        ->and(web('POST', "/console/applications/$application/credentials/$id/rotate")->getStatusCode())->toBe(403)
        ->and(web('POST', "/console/applications/$application/disable")->getStatusCode())->toBe(403);

    // Without the CSRF token it is refused like any change.
    $token = Browser::$csrf;
    Browser::$csrf = 'forged';
    expect(web('POST', $revoke)->getStatusCode())->toBeIn([403, 419]);
    Browser::$csrf = $token;

    expect(web('POST', $revoke)->headers->get('Location'))->toEndWith('/console')
        ->and(DB::table('application_credentials')->where('id', $id)->value('status'))->toBe('revoked')
        ->and(DB::table('audit_events')->where('event_type', 'credential.revoked')->where('actor_id', $context->userId)->count())->toBe(1);
    DB::update("UPDATE tenants SET status = 'active' WHERE id = ?", [$context->tenantId]);
    expect(Developers::call('GET', '/api/v1/application', $issued->reveal())->getStatusCode())->toBe(401);
});
