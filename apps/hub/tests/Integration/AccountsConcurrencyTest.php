<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountTokens;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Hub;
use Tests\Support\Postgres;

// Competing transactions in separate database sessions. A third session holds a table lock until the server shows
// both competitors waiting, so that both really reach the statement under test together.

const CONCURRENT_PASSWORD = 'synthetic correct horse battery';

beforeEach(function (): void {
    $this->hub = Hub::fresh();
    config()->set('mail.default', 'array');
    $this->other = Postgres::connect((string) getenv('DB_USERNAME'), (string) getenv('DB_PASSWORD'));
});

afterEach(function (): void {
    unset($this->other);
    $this->hub->destroy();
});

function accountChild(Hub $hub, string ...$arguments): Child
{
    return $hub->child([], base_path('tests/Support/accounts-child.php'), ...$arguments);
}

function waitingSessions(int $sessions): void
{
    $deadline = hrtime(true) + 20_000_000_000;
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(2_000);
    }
}

function pendingUser(): string
{
    $id = (string) DB::selectOne("INSERT INTO users (email, password, display_name, status) VALUES ('race@example.test', ?, 'Race', 'pending') RETURNING id", [app('hash')->make(CONCURRENT_PASSWORD)])->id;

    return $id;
}

it('lets one of two simultaneous uses of a verification token win, with one workspace', function (): void {
    $user = pendingUser();
    $token = app(AccountTokens::class)->issue($user, AccountTokens::VERIFICATION, 3600);
    $this->other->exec('BEGIN; LOCK TABLE account_tokens IN EXCLUSIVE MODE');
    $one = accountChild($this->hub, 'verify', $token, CONCURRENT_PASSWORD);
    $two = accountChild($this->hub, 'verify', $token, CONCURRENT_PASSWORD);
    waitingSessions(2);
    $this->other->exec('COMMIT');
    $answers = [$one->line(), $two->line()];
    sort($answers);
    expect($answers)->toBe(['ok false', 'ok true'])
        ->and(DB::table('tenants')->where('owner_user_id', $user)->count())->toBe(1)
        ->and(DB::table('tenant_memberships')->where('user_id', $user)->count())->toBe(1)
        ->and(DB::selectOne('SELECT status FROM users WHERE id = ?', [$user])->status)->toBe('active');
});

it('lets one of two simultaneous uses of a reset token win and raises the generation once', function (): void {
    $user = (string) DB::selectOne("INSERT INTO users (email, password, display_name, status, email_verified_at) VALUES ('reset@example.test', 'x', 'Reset', 'active', now()) RETURNING id")->id;
    $token = app(AccountTokens::class)->issue($user, AccountTokens::RESET, 3600);
    $before = (int) DB::selectOne('SELECT session_generation AS g FROM users WHERE id = ?', [$user])->g;
    $this->other->exec('BEGIN; LOCK TABLE account_tokens IN EXCLUSIVE MODE');
    $one = accountChild($this->hub, 'reset', $token, CONCURRENT_PASSWORD.' one');
    $two = accountChild($this->hub, 'reset', $token, CONCURRENT_PASSWORD.' two');
    waitingSessions(2);
    $this->other->exec('COMMIT');
    $answers = [$one->line(), $two->line()];
    sort($answers);
    expect($answers)->toBe(['ok false', 'ok true'])
        ->and((int) DB::selectOne('SELECT session_generation AS g FROM users WHERE id = ?', [$user])->g)->toBe($before + 1);
});

it('provisions the personal workspace of one user once when two transactions try it together', function (): void {
    $user = (string) DB::selectOne("INSERT INTO users (email, password, display_name, status, email_verified_at) VALUES ('ws@example.test', 'x', 'Ws', 'active', now()) RETURNING id")->id;
    $this->other->exec('BEGIN; LOCK TABLE tenants IN EXCLUSIVE MODE');
    $one = accountChild($this->hub, 'provision', $user);
    $two = accountChild($this->hub, 'provision', $user);
    waitingSessions(2);
    $this->other->exec('COMMIT');
    expect([$one->line(), $two->line()])->toBe(['ok done', 'ok done'])
        ->and(DB::table('tenants')->where('owner_user_id', $user)->count())->toBe(1)
        ->and(DB::table('tenant_memberships')->where('user_id', $user)->count())->toBe(1)
        ->and(DB::table('document_type_labels')->count())->toBe(1)
        ->and(DB::table('audit_events')->where('event_type', 'workspace.provisioned')->count())->toBe(1);
});
