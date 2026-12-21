<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Installation\Deployment;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use RuntimeException;

/** A disposable installation: an empty database, a private temporary directory and the configuration to use them. */
final class Hub
{
    public const string ORIGIN = 'https://hub.example.test';

    private function __construct(public readonly string $directory) {}

    /** Migrated and configured, not initialized. */
    public static function fresh(): self
    {
        if (getenv('SIGNPORT_TEST_PG_EPHEMERAL') !== '1') {
            throw new RuntimeException('set SIGNPORT_TEST_PG_EPHEMERAL=1 for a disposable PostgreSQL database');
        }
        $directory = realpath(sys_get_temp_dir()).'/signport-'.bin2hex(random_bytes(6));
        mkdir($directory, 0700);
        mkdir("$directory/documents", 0700);
        mkdir("$directory/signed", 0700);
        mkdir("$directory/engine", 0700);
        $hub = new self($directory);
        // A test that forgets destroy(), or dies, still leaves nothing behind: only this fixture's own directory goes.
        register_shutdown_function(static function () use ($hub): void {
            if (is_dir($hub->directory)) {
                $hub->destroy();
            }
        });
        foreach ($hub->settings() as $name => $value) {
            config()->set("signport.$name", $value);
        }
        config()->set('signport.operating_mode', 'testing');
        config()->set('signport.deployment', 'self_hosted');
        // Only encrypts the synthetic consent manifests of this process.
        config()->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        app()->forgetInstance('encrypter');
        self::must('db:wipe', ['--force' => true]);
        self::must('migrate', ['--force' => true]);
        // HTTP serves only a recorded deployment; a test of accounts needs no whole installation for that.
        app(Deployment::class)->record();

        return $hub;
    }

    /** As a database that no initialization recorded yet. */
    public static function forgetDeployment(): void
    {
        DB::unprepared('ALTER TABLE deployment_record DISABLE TRIGGER USER; DELETE FROM deployment_record; ALTER TABLE deployment_record ENABLE TRIGGER USER');
    }

    public static function initialized(): self
    {
        $hub = self::fresh();
        self::must('signport:installation:init');

        return $hub;
    }

    /** @return array{self, string} with one active key */
    public static function withActiveKey(): array
    {
        $hub = self::initialized();
        $kid = self::generate();
        self::must('signport:keys:activate', ['kid' => $kid]);

        return [$hub, $kid];
    }

    public static function generate(): string
    {
        self::must('signport:keys:generate');
        $pending = DB::selectOne('SELECT kid FROM authorization_signing_keys ORDER BY created_at DESC LIMIT 1');

        return $pending->kid;
    }

    /** @param array<string, mixed> $arguments */
    public static function must(string $command, array $arguments = []): void
    {
        if (Artisan::call($command, $arguments) !== 0) {
            throw new RuntimeException("$command failed: ".Artisan::output());
        }
    }

    public function path(string $name): string
    {
        return "$this->directory/$name";
    }

    public function keyring(string $name): string
    {
        return "$this->directory/keyring/$name";
    }

    public function status(string $kid): ?string
    {
        return DB::selectOne('SELECT status FROM authorization_signing_keys WHERE kid = ?', [$kid])?->status;
    }

    /** Ends the verification window of a superseded key, which no command and no statement otherwise can. */
    public static function endVerification(string $kid): void
    {
        DB::unprepared('ALTER TABLE authorization_signing_keys DISABLE TRIGGER USER');
        DB::update("UPDATE authorization_signing_keys SET verify_until = clock_timestamp() - interval '1 second' WHERE kid = ?", [$kid]);
        DB::unprepared('ALTER TABLE authorization_signing_keys ENABLE TRIGGER USER');
    }

    /** @return array<string, string> file contents by path, to compare two states */
    public function snapshot(): array
    {
        $files = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::SELF_FIRST) as $file) {
            $files[(string) $file] = is_dir((string) $file) ? 'directory' : (string) file_get_contents((string) $file);
        }
        ksort($files);

        return $files;
    }

    /** @return array<string, string> */
    public function environment(): array
    {
        $environment = [
            'PATH' => (string) getenv('PATH'), 'LOG_LEVEL' => 'emergency', 'APP_ENV' => 'testing', 'SIGNPORT_OPERATING_MODE' => 'testing', 'SIGNPORT_DEPLOYMENT' => 'self_hosted',
            'SIGNPORT_ISSUER_ORIGIN' => self::ORIGIN, 'SIGNPORT_DISPLAY_NAME' => 'Test Hub', 'SIGNPORT_SOURCE_CODE_URL' => 'https://code.example.test/hub',
            'SIGNPORT_AUTHZ_KEYRING_DIR' => $this->path('keyring'), 'SIGNPORT_RECOVERY_STATE_DIR' => $this->path('recovery'),
            'SIGNPORT_DOCUMENT_STORAGE_DIR' => $this->path('documents'), 'SIGNPORT_SIGNED_STORAGE_DIR' => $this->path('signed'), 'APP_KEY' => (string) config('app.key'),
            'SIGNPORT_RESPONSE_SEALING_KEYRING_DIR' => $this->path('sealing'), 'SIGNPORT_IDEMPOTENCY_HMAC_KEYRING_DIR' => $this->path('hmac'),
        ];
        foreach (['DB_HOST', 'DB_PORT', 'DB_DATABASE', 'DB_USERNAME', 'DB_PASSWORD'] as $name) {
            if (getenv($name) !== false) {
                $environment[$name] = (string) getenv($name);
            }
        }

        return $environment;
    }

    /** @param array<string, string> $environment */
    public function child(array $environment, string ...$command): Child
    {
        return new Child([PHP_BINARY, ...array_values($command)], [...$this->environment(), ...$environment]);
    }

    /** An artisan command in its own process. */
    public function artisan(string ...$arguments): Child
    {
        return $this->child([], base_path('artisan'), ...array_values($arguments));
    }

    /** An artisan command that kills itself (SIGKILL) at a checkpoint. */
    public function killedAt(string $point, string ...$arguments): Child
    {
        return $this->child([], __DIR__.'/checkpoint-child.php', 'kill', $point, ...array_values($arguments));
    }

    /** An artisan command that prints "reached" at a checkpoint and goes on after it reads a line. */
    public function pausedAt(string $point, string ...$arguments): Child
    {
        return $this->child(['PGAPPNAME' => 'paused'], __DIR__.'/checkpoint-child.php', 'pause', $point, ...array_values($arguments));
    }

    /** A long-running worker that answers one line per request (see worker-child.php). */
    public function worker(): Child
    {
        return $this->child([], __DIR__.'/worker-child.php');
    }

    public static function files(): Keyring
    {
        return app(Keyring::class);
    }

    public function destroy(): void
    {
        exec('chmod -R u+rwX '.escapeshellarg($this->directory).' && rm -rf '.escapeshellarg($this->directory));
    }

    /** @return array<string, string> */
    private function settings(): array
    {
        return [
            'issuer_origin' => self::ORIGIN, 'display_name' => 'Test Hub', 'source_code_url' => 'https://code.example.test/hub',
            'keyring_dir' => $this->path('keyring'), 'recovery_state_dir' => $this->path('recovery'),
            'document_storage_dir' => $this->path('documents'), 'signed_storage_dir' => $this->path('signed'), 'engine_artifact_dir' => $this->path('engine'),
            'response_sealing_keyring_dir' => $this->path('sealing'), 'idempotency_hmac_keyring_dir' => $this->path('hmac'),
        ];
    }
}
