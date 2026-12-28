<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Providers;

use App\Domain\Accounts\AccountTokens;
use App\Domain\Applications\ApplicationDocumentAccess;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Documents\ApplicationDocumentPolicy;
use App\Domain\Engine\EngineObservations;
use App\Domain\Engine\EngineTiming;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\HolderPolicy;
use App\Domain\Finalization\UnconfiguredFinalizationEngine;
use App\Domain\Finalization\UnimplementedHolderPolicy;
use App\Domain\Installation\Capability;
use App\Domain\Installation\IdentityConfiguration;
use App\Domain\Installation\IdentityUnavailable;
use App\Domain\Installation\InstallationGate;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\InstallationStore;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\RecoveryJournal;
use App\Domain\Installation\ServiceGate;
use App\Domain\Installation\StageGate;
use App\Domain\Installation\StagingProfile;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\DecisionClock;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\LocalAuthorization\Secrets\SecretStore;
use App\Http\Session\MinimalSessionHandler;
use App\Http\Surfaces;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use App\Infrastructure\Database\DatabaseTransport;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\EngineFinalizationAdapter;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use App\Infrastructure\Files\Checkpoints;
use App\Infrastructure\Files\FileProblem;
use App\Infrastructure\Files\NoCheckpoints;
use App\Infrastructure\Files\PrivateFiles;
use App\Infrastructure\Files\PrivateLocation;
use App\Infrastructure\Mail\AccountMailHandler;
use App\Infrastructure\Mail\InvitationMailHandler;
use App\Infrastructure\Outbox\Outbox;
use App\Infrastructure\Outbox\OutboxWorker;
use App\Infrastructure\Storage\OriginalStorage;
use App\Infrastructure\Storage\SignedArtifactStorage;
use Closure;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Mail\Mailer;
use Illuminate\Database\Connection;
use Illuminate\Database\Connectors\ConnectionFactory;
use Illuminate\Database\PostgresConnection;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use PDO;

final class SignPortServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // One canonical schema set, from the repository; the path is not configurable, so it cannot be redirected.
        $this->app->singleton(SchemaValidator::class, fn (): SchemaValidator => new SchemaValidator(
            $this->app->basePath('../../packages/protocol/schemas'),
        ));

        $this->app->bind(StageGate::class, fn (): StageGate => StageGate::ofThisBuild());

        $this->app->bind(OperatingMode::class, function (): OperatingMode {
            $configured = config('signport.operating_mode');

            $environment = config('app.env');

            return new OperatingMode(
                is_string($configured) ? $configured : null,
                (string) $this->app->environment(),
                is_string($environment) ? $environment : 'production',
                $this->app instanceof Application && $this->app->configurationIsCached(),
                $this->app->make(StageGate::class),
                fn (): ServiceGate => $this->app->make(ServiceGate::class),
                new StagingProfile(
                    (string) $this->app->environment(), is_string($environment) ? $environment : 'production', config('app.debug'),
                    config('signport.issuer_origin'), config('signport.console_origin'), config('signport.api_origin'),
                    config('signport.staging_origins'), config('signport.registration'), config('signport.lab_finalization'),
                ),
            );
        });

        // An application uses only the documents it created (README, "Documentos").
        $this->app->bind(ApplicationDocumentPolicy::class, ApplicationDocumentAccess::class);

        $this->app->bind(OriginalStorage::class, fn (): OriginalStorage => new OriginalStorage(
            $this->path('document_storage_dir'),
            $this->repository(),
            config()->integer('signport.max_document_bytes'),
        ));

        // Inert unless the laboratory switch is on in a development or testing installation (ADR-0024).
        $this->app->bind(FinalizationEngine::class, function (): FinalizationEngine {
            // A mode without a refusal is development or testing (OperatingMode).
            $laboratory = config('signport.lab_finalization') === true
                && $this->app->make(OperatingMode::class)->modeRefusalReason() === null;

            return $this->app->make($laboratory ? EngineFinalizationAdapter::class : UnconfiguredFinalizationEngine::class);
        });
        $this->app->bind(HolderPolicy::class, UnimplementedHolderPolicy::class);

        // MVP-5: the Hub's private copy of signed artifacts. The Engine reads and writes only the shared directory; this
        // one is the Hub's alone. The Engine's exported artifacts are read from where the Engine writes them.
        $this->app->bind(SignedArtifactStorage::class, fn (): SignedArtifactStorage => new SignedArtifactStorage(
            $this->path('signed_storage_dir'),
            $this->path('engine_artifact_dir') ?? $this->path('document_storage_dir'),
            $this->repository(),
            config()->integer('signport.max_document_bytes'),
        ));

        $this->app->bind(EngineSettings::class, function (): EngineSettings {
            $engine = config('signport.engine');
            $engine = is_array($engine) ? $engine : [];

            return new EngineSettings(
                self::text($engine['base_url'] ?? null) ?? throw new InvalidArgumentException('ENGINE_BASE_URL is not set'),
                self::text($engine['service_token'] ?? null) ?? throw new InvalidArgumentException('ENGINE_SERVICE_TOKEN is not set'),
                // EXC-01: plain HTTP needs a usable development, testing or staging mode in a non-production environment,
                // so the mode counts only when nothing (APP_ENV=production included) refuses it.
                $this->app->make(OperatingMode::class)->capabilityRefusalReason(Capability::CertificateInspection) === null ? $this->app->make(OperatingMode::class)->mode() : null,
                self::text($engine['ca_bundle'] ?? null),
                self::text($engine['client_certificate'] ?? null),
                self::text($engine['client_key'] ?? null),
                createTimeout: (float) $this->app->make(EngineTiming::class)->tau(), // the POST is bounded by tau = D + 10 (plan §15.3)
            );
        });
        $this->app->bind(EngineTransport::class, fn (): EngineTransport => new EngineTransport($this->app->make(EngineSettings::class)));
        $this->app->bind(EngineClient::class, fn (): EngineClient => new EngineClient(
            $this->app->make(EngineTransport::class),
            $this->app->make(SchemaValidator::class),
            $this->app->make(EngineSettings::class),
        ));
        $this->app->singleton(EngineTiming::class, fn (): EngineTiming => EngineTiming::fromConfig());
        $this->registerInstallation();
        $this->registerIssuance();
        $this->registerAccounts();
    }

    private function registerIssuance(): void
    {
        $this->app->bind(SecretStore::class, fn (): SecretStore => new SecretStore(
            $this->app->make(Connection::class),
            $this->app->make(PrivateFiles::class),
            fn (SecretKind $kind): ?string => $this->path($kind->directorySetting()),
            $this->repository(),
        ));
        // The high-water mark of decision instants lives as long as the worker (plan §9.3).
        $this->app->singleton(DecisionClock::class, fn (): DecisionClock => new DecisionClock($this->app->make(Connection::class)));
        $this->app->when(ConsumeAuthorization::class)->needs(Closure::class)->give(fn (): Closure => function (): Connection {
            // A connection of its own, to the same configured primary, with a bounded connect.
            $config = (array) $this->app->make(Connection::class)->getConfig();
            $config['options'] = [PDO::ATTR_TIMEOUT => 2] + (is_array($config['options'] ?? null) ? $config['options'] : []);

            return $this->app->make(ConnectionFactory::class)->make($config, 'signport_resolution');
        });
        $this->app->when(IssueAuthorization::class)->needs(Closure::class)
            ->give(fn (): Closure => fn (): EngineObservations => $this->app->make(EngineObservations::class));
        $this->app->when(IssueAuthorization::class)->needs('$ttl')->give(function (): int {
            $ttl = config('signport.authorization_ttl_seconds', IssueAuthorization::DEFAULT_TTL);

            return is_numeric($ttl) ? (int) $ttl : throw new InvalidArgumentException('SIGNPORT_AUTHORIZATION_TTL_SECONDS is not a number');
        });
    }

    private function registerAccounts(): void
    {
        $this->app->bind(AccountMailHandler::class, fn (): AccountMailHandler => new AccountMailHandler(
            $this->app->make(Connection::class),
            $this->app->make(AccountTokens::class),
            $this->app->make(Mailer::class),
            $this->app->make(Surfaces::class)->appOrigin(),
            config()->integer('signport.email_verification_ttl_seconds'),
            config()->integer('signport.password_reset_ttl_seconds'),
        ));
        $this->app->bind(OutboxWorker::class, fn (): OutboxWorker => new OutboxWorker(
            $this->app->make(Outbox::class),
            $this->app->make(Connection::class),
            $this->app->make(AuditRecorder::class),
            [$this->app->make(AccountMailHandler::class), $this->app->make(InvitationMailHandler::class)],
            config()->integer('signport.outbox_max_attempts'),
        ));
    }

    private static function text(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }

    private function registerInstallation(): void
    {
        // Every connection, of any command or request, passes here before it is opened.
        Connection::resolverFor('pgsql', static function (PDO|Closure $pdo, string $database, string $prefix, array $config): PostgresConnection {
            $refusal = DatabaseTransport::refusalReason($config['host'] ?? null, $config['sslmode'] ?? null);
            if ($refusal !== null) {
                throw new IdentityUnavailable($refusal);
            }

            return new PostgresConnection($pdo, $database, $prefix, $config);
        });

        $this->app->bind(Checkpoints::class, NoCheckpoints::class);

        $this->app->bind(InstallationIdentity::class, fn (): InstallationIdentity => new InstallationIdentity(
            fn (): IdentityConfiguration => IdentityConfiguration::validated(
                config('signport.issuer_origin'),
                config('signport.display_name'),
                config('signport.source_code_url'),
                $this->app->make(OperatingMode::class),
                $this->app->make(SchemaValidator::class),
            ),
            $this->app->make(InstallationStore::class),
        ));

        $this->app->bind(ServiceGate::class, fn (): ServiceGate => new InstallationGate(
            $this->app->make(InstallationIdentity::class),
            fn (): RecoveryJournal => $this->app->make(RecoveryJournal::class),
        ));

        $this->app->bind(Keyring::class, fn (): Keyring => new Keyring(
            $this->path('keyring_dir') ?? throw new KeyringUnavailable('SIGNPORT_AUTHZ_KEYRING_DIR is not set'),
            $this->path('keyring_passphrase_file'),
            $this->app->make(PrivateFiles::class),
            $this->repository(),
        ));

        $this->app->bind(RecoveryJournal::class, function (): RecoveryJournal {
            $directory = $this->path('recovery_state_dir') ?? throw new FileProblem('SIGNPORT_RECOVERY_STATE_DIR is not set');
            $keyring = $this->path('keyring_dir');
            if ($keyring !== null && (PrivateLocation::within($directory, $keyring) || PrivateLocation::within($keyring, $directory))) {
                throw new FileProblem('the recovery state and keyring directories must be separate');
            }

            return new RecoveryJournal($directory, $this->app->make(PrivateFiles::class), $this->repository());
        });
    }

    public function boot(): void
    {
        Session::extend('signport', fn (Application $app): MinimalSessionHandler => new MinimalSessionHandler(
            $app->make(Connection::class), config()->string('session.table'), config()->integer('session.lifetime'), $app,
        ));

        RateLimiter::for('signport.public', static fn (Request $request): Limit => Limit::perMinute(
            config()->integer('signport.public_requests_per_minute'),
        )->by(self::network((string) $request->ip())));
    }

    /** An IPv6 client controls at least a /64, so that is what gets one allowance. */
    private static function network(string $address): string
    {
        $bytes = @inet_pton($address);
        $isIpv6 = $bytes !== false && strlen($bytes) === 16 && ! str_starts_with($bytes, str_repeat("\0", 10)."\xFF\xFF");

        return $isIpv6 ? bin2hex(substr($bytes, 0, 8)) : $address;
    }

    private function path(string $setting): ?string
    {
        $path = config("signport.$setting");

        return is_string($path) && $path !== '' ? $path : null;
    }

    private function repository(): string
    {
        return $this->app->basePath('../..');
    }
}
