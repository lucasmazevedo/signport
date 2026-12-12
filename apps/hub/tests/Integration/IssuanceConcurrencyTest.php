<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Tenancy\AuthoritySuspension;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Issuance;
use Tests\Support\TransportFixture;

/** A5 lock matrix (plan §12.3): issuance and replay against what runs beside them, in separate database sessions. */
beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('concurrency');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
    $this->attempt = Issuance::consented($this->domain);
});

afterEach(function (): void {
    $this->hub->destroy();
});

function issuer(string $key = '-', string ...$checkpoint): Child
{
    $environment = ['ENGINE_BASE_URL' => TransportFixture::get()->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN, 'PGAPPNAME' => 'issuer'];

    return test()->hub->child($environment, base_path('tests/Support/issue-child.php'), test()->domain->user, test()->attempt, $key, ...$checkpoint);
}

/** Until a second database session of an issuer waits for a lock. */
function waitUntilBlocked(): void
{
    for ($i = 0; $i < 300; $i++) {
        if (DB::scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'issuer' AND wait_event_type = 'Lock'") > 0) {
            return;
        }
        usleep(5_000);
    }
    throw new RuntimeException('no issuer waits for a lock');
}

function statuses(): array
{
    return DB::table('local_authorizations')->orderBy('issued_at')->pluck('status')->all();
}

it('gives two concurrent requests with one key one authorization and the same bytes', function (): void {
    $first = issuer('synthetic-concurrent-key-01', 'pause', 'issue:decided');
    expect($first->line())->toBe('reached');
    $second = issuer('synthetic-concurrent-key-01');
    waitUntilBlocked();
    $first->send('go');

    $a = $first->line();
    expect($a)->toStartWith('issued ')->and($second->line())->toBe($a)->and(statuses())->toBe(['issued'])
        ->and(DB::table('idempotency_records')->count())->toBe(1);
});

it('serializes two issuances of one attempt, leaving exactly one issued (AC-15)', function (): void {
    $first = issuer('-', 'pause', 'issue:decided');
    expect($first->line())->toBe('reached');
    $second = issuer();
    waitUntilBlocked();
    $first->send('go');

    expect($first->line())->toStartWith('issued ')->and($second->line())->toStartWith('issued ')
        ->and(statuses())->toBe(['revoked', 'issued']);
});

it('makes a consent withdrawal wait for the issuance, then revokes what it issued', function (): void {
    $issuer = issuer('-', 'pause', 'issue:decided');
    expect($issuer->line())->toBe('reached');

    expect(fn () => app(Consents::class)->withdraw($this->domain->actor(), $this->attempt))->toThrow(Exception::class);
    $issuer->send('go');
    expect($issuer->line())->toStartWith('issued ');
    app(Consents::class)->withdraw($this->domain->actor(), $this->attempt);

    expect(statuses())->toBe(['revoked']);
});

it('makes a membership revocation wait for the issuance, then revokes what it issued', function (): void {
    $issuer = issuer('-', 'pause', 'issue:decided');
    expect($issuer->line())->toBe('reached');

    expect(fn () => app(AuthoritySuspension::class)->suspend('membership', $this->domain->membership))->toThrow(Exception::class);
    $issuer->send('go');
    expect($issuer->line())->toStartWith('issued ');
    app(AuthoritySuspension::class)->suspend('membership', $this->domain->membership);

    expect(statuses())->toBe(['revoked']);
});

it('holds the keyring fence through the commit, so a revocation cannot slip in (F0)', function (): void {
    $issuer = issuer('-', 'pause', 'issue:decided');
    expect($issuer->line())->toBe('reached');

    $revocation = $this->hub->artisan('signport:keys:revoke', $this->kid, '--reason=compromise', '--force');
    usleep(700_000);
    expect($revocation->isRunning())->toBeTrue()->and($this->hub->status($this->kid))->toBe('active');
    $issuer->send('go');

    expect($issuer->line())->toStartWith('issued ')->and($revocation->wait())->toBe(0)
        ->and($this->hub->status($this->kid))->toBe('revoked')->and(statuses())->toBe(['revoked']);
});

it('commits nothing when the worker dies before the commit', function (): void {
    expect(issuer('synthetic-concurrent-key-02', 'kill', 'issue:decided')->wait())->toBe(137);

    expect(statuses())->toBe([])->and(DB::table('idempotency_records')->count())->toBe(0)
        ->and(issuer('synthetic-concurrent-key-02')->line())->toStartWith('issued ');
});
