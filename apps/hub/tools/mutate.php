<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Targeted mutation of the decision code (plan §20, §21). Each mutation must make the suite fail; a survivor or
// a mutation whose text no longer exists fails the run. The pinned runtime carries no coverage driver, so the
// mutations are listed explicitly instead of generated. Files are restored byte for byte.

$plan = $argc === 2 && $argv[1] === '--plan';
if ($argc !== 1 && ! $plan) {
    fwrite(STDERR, "usage: php tools/mutate.php [--plan]\n");
    exit(1);
}

$root = dirname(__DIR__);
$guard = 'app/Domain/Installation/OperatingMode.php';
$gate = 'app/Domain/Installation/StageGate.php';
$staging = 'app/Domain/Installation/StagingProfile.php';
$stagingTests = ['tests/Integration/StagingTest.php', 'tests/Integration/SelectionHttpTest.php'];
$renderer = 'app/Http/CanonicalErrorRenderer.php';
$correlation = 'app/Http/Middleware/CorrelationId.php';
$body = 'app/Http/Middleware/LimitRequestBody.php';
$json = 'app/Infrastructure/Cryptography/Json/StrictJson.php';
$profile = 'app/Infrastructure/Cryptography/Json/JsonProfile.php';
$base64 = 'app/Infrastructure/Cryptography/Base64/StrictBase64Url.php';
$jcs = 'app/Infrastructure/Cryptography/Jcs/Jcs.php';
$verifier = 'app/Infrastructure/Cryptography/Jws/JwsVerifier.php';
$publicKey = 'app/Infrastructure/Cryptography/Jws/Es256PublicKey.php';
$signer = 'app/Infrastructure/Cryptography/Jws/JwsSigner.php';
$schemaValidator = 'app/Infrastructure/Contracts/SchemaValidator.php';
$sealer = 'app/Infrastructure/Cryptography/Sealing/ResponseSealer.php';
$context = 'app/Infrastructure/Cryptography/Sealing/SealingContext.php';
$files = 'app/Infrastructure/Files/PrivateFiles.php';
$fence = 'app/Infrastructure/Cryptography/Keyring/KeyringFence.php';
$keyring = 'app/Infrastructure/Cryptography/Keyring/Keyring.php';
$signing = 'app/Domain/Installation/Keys/SigningKeyring.php';
$signingKey = 'app/Domain/Installation/Keys/SigningKey.php';
$keyStore = 'app/Domain/Installation/Keys/SigningKeyStore.php';
$administration = 'app/Domain/Installation/Keys/KeyAdministration.php';
$identity = 'app/Domain/Installation/InstallationIdentity.php';
$identityConfiguration = 'app/Domain/Installation/IdentityConfiguration.php';
$initialize = 'app/Domain/Installation/InitializeInstallation.php';
$installationGate = 'app/Domain/Installation/InstallationGate.php';
$journal = 'app/Domain/Installation/RecoveryJournal.php';
$transport = 'app/Infrastructure/Database/DatabaseTransport.php';
$host = 'app/Http/Middleware/RequireIssuerHost.php';
$proxies = 'app/Http/Middleware/TrustedProxies.php';
$jwks = 'app/Http/Controllers/WellKnown/JwksController.php';
$show = 'app/Console/Commands/ShowInstallation.php';
$provider = 'app/Providers/SignPortServiceProvider.php';
$uuid = 'app/Infrastructure/Cryptography/Sealing/Uuid.php';
$schema = 'database/migrations/2026_12_11_000002_create_domain_tables.php';
$recorder = 'app/Domain/Audit/AuditRecorder.php';
$retention = 'app/Domain/Audit/AuditRetention.php';
$revocation = 'app/Domain/LocalAuthorization/AuthorizationRevocation.php';
$tenancy = 'app/Domain/Tenancy/TenantContext.php';
$documents = 'app/Domain/Documents/Documents.php';
$originals = 'app/Infrastructure/Storage/OriginalStorage.php';
$workflow = 'app/Domain/Signatures/SigningWorkflow.php';
$consent = 'app/Domain/Consent/Consents.php';
$locks = 'app/Infrastructure/Database/Locks.php';
$timing = 'app/Domain/Engine/EngineTiming.php';
$dispatcher = 'app/Domain/Engine/EngineDispatcher.php';
$binding = 'app/Domain/Engine/PreparationBinding.php';
$material = 'app/Domain/Engine/RequestMaterial.php';
$engineTransport = 'app/Infrastructure/Engine/EngineTransport.php';
$engineSettings = 'app/Infrastructure/Engine/EngineSettings.php';
$engineClient = 'app/Infrastructure/Engine/EngineClient.php';
$validationReport = 'app/Infrastructure/Engine/Dto/ValidationReport.php';
$observations = 'app/Domain/Engine/EngineObservations.php';
$incidents = 'app/Domain/Engine/IntegrityIncidents.php';
$incidentLifecycle = 'app/Domain/Engine/IncidentLifecycle.php';
$observationOrder = 'app/Domain/Engine/ObservationOrder.php';
$recovery = 'app/Domain/Installation/RestoreRecovery.php';
$recoveryAdmission = 'app/Infrastructure/Database/RestoreAdmission.php';
$issuance = 'app/Domain/LocalAuthorization/IssueAuthorization.php';
$csrf = 'app/Http/Middleware/RequireCsrfToken.php';
$session = 'app/Http/Middleware/RequireSession.php';

$isolated = ['tests/Unit', 'tests/Feature', 'tests/Contract'];
$issuanceTests = ['tests/Integration/IssuanceTest.php'];
$issuanceHttp = ['tests/Integration/IssuanceHttpTest.php'];
$jsonRequest = 'app/Http/Controllers/Api/V1/Support/JsonRequest.php';
$consume = 'app/Domain/LocalAuthorization/ConsumeAuthorization.php';
$revoke = 'app/Domain/LocalAuthorization/RevokeAuthorization.php';
$records = 'app/Domain/LocalAuthorization/IdempotencyRecords.php';
$continuity = 'app/Domain/LocalAuthorization/DatabaseContinuity.php';
$consumeTests = ['tests/Integration/ConsumeTest.php'];
$consumeRaces = ['tests/Integration/ConsumeConcurrencyTest.php'];
$consumeHttp = ['tests/Integration/ConsumeHttpTest.php'];
$lifecycle = ['tests/Integration/KeyLifecycleTest.php'];
$crash = ['tests/Integration/KeyCrashTest.php'];
$installation = ['tests/Integration/InstallationTest.php'];
$public = ['tests/Integration/PublicIdentityTest.php'];
$shown = ['tests/Integration/InstallationShowTest.php'];
$schemaTests = ['tests/Integration/DomainSchemaTest.php'];
$actions = ['tests/Integration/DomainActionsTest.php'];
$documentTests = ['tests/Integration/DocumentIntakeTest.php', 'tests/Integration/DocumentsHttpTest.php'];
$intake = 'app/Domain/Documents/DocumentIntake.php';
$library = 'app/Domain/Documents/DocumentLibrary.php';
$uploadRoutes = 'app/Http/UploadRoutes.php';
$uploadController = 'app/Http/Controllers/Web/Documents/DocumentUploadController.php';
$fileController = 'app/Http/Controllers/Web/Documents/DocumentFileController.php';
$pagesController = 'app/Http/Controllers/Web/Documents/DocumentsController.php';
$homeController = 'app/Http/Controllers/Web/Account/HomeController.php';
$workerController = 'app/Http/Controllers/Web/Documents/PdfWorkerController.php';
$tenantContext = 'app/Domain/Tenancy/TenantContext.php';
$signerAccess = 'app/Domain/Signatures/SignerAccess.php';
// OwnSigning::resolve repeats the administrator and archived checks that SigningWorkflow::createRequest makes again under
// its own lock; mutating the first only re-raises the refusal of the second, so no mutant of it is kept (equivalent).
$ownSigning = 'app/Domain/Signatures/OwnSigning.php';
$workflow = 'app/Domain/Signatures/SigningWorkflow.php';
// Not mutated: the `=== Refusal::Conflict` test before the recovery lookup. A refusal that is not a conflict is raised before
// the INSERT, where no deterministic barrier separates it from the first read of OwnSigning; it is covered by reasoning only.
$invitation = 'app/Domain/Signatures/HostedInvitation.php';
$admission = 'app/Domain/Signatures/ResultAdmission.php';
$sentRequests = 'app/Domain/Signatures/SentRequests.php';
$startAttempt = 'app/Domain/Engine/StartAttempt.php';
$entitlements = 'app/Domain/PublicApi/Entitlements.php';
$invitationTests = ['tests/Integration/InvitationTest.php', 'tests/Integration/InvitationRaceTest.php', 'tests/Integration/HostedSigningTest.php'];
$journeyTests = ['tests/Integration/SigningJourneyTest.php'];
$raceTests = ['tests/Integration/OwnSigningRaceTest.php', 'tests/Integration/OwnSigningTest.php'];
$signerTests = ['tests/Integration/SignerAccessTest.php', 'tests/Integration/DocumentIntakeTest.php', 'tests/Integration/OwnSigningTest.php', 'tests/Integration/SignaturesHttpTest.php'];
$postSize = 'app/Http/Middleware/ValidatePostSizeExceptUploads.php';
$access = 'app/Domain/Documents/DocumentAccess.php';
$denyPolicy = 'app/Domain/Documents/DenyApplicationDocuments.php';
$applicationTests = ['tests/Integration/DocumentApplicationAccessTest.php'];
$documentMigration = 'database/migrations/2026_12_19_000010_add_document_metadata.php';
$concurrency = ['tests/Integration/DomainConcurrencyTest.php'];
$dispatch = ['tests/Integration/EngineDispatchTest.php'];
$dispatchCrash = ['tests/Integration/EngineDispatchCrashTest.php'];
$observationTests = ['tests/Integration/EngineObservationTest.php'];
$recoveryTests = ['tests/Integration/RestoreRecoveryTest.php'];

$credentialsDomain = 'app/Domain/Applications/ApplicationCredentials.php';
$applicationsDomain = 'app/Domain/Applications/Applications.php';
$developerAccess = 'app/Domain/Applications/DeveloperAccess.php';
$applicationAuth = 'app/Http/Middleware/AuthenticateApplication.php';
$apiHost = 'app/Http/Middleware/RequireApiHost.php';
$consoleHttp = ['tests/Integration/AccountsHttpTest.php'];
$applicationsMigration = 'database/migrations/2026_12_20_000020_create_applications_and_credentials.php';
$throttle = 'app/Http/Middleware/ThrottleConsoleMutation.php';
$quickStart = 'app/Http/Controllers/Web/Console/QuickStart.php';
$developerTests = ['tests/Integration/DeveloperAccessTest.php', 'tests/Integration/PublicApiAuthTest.php'];
$signingApi = ['tests/Integration/PublicApiSigningTest.php'];
$apiDocuments = 'app/Domain/PublicApi/ApiDocuments.php';
$deployment = 'app/Domain/Installation/Deployment.php';
$library = 'app/Domain/Documents/DocumentLibrary.php';
$appAccess = 'app/Domain/Applications/ApplicationAccess.php';
$documentPolicy = 'app/Domain/Applications/ApplicationDocumentAccess.php';
$idempotency = 'app/Domain/PublicApi/Idempotency.php';
$entitlements = 'app/Domain/PublicApi/Entitlements.php';
$signingRequests = 'app/Domain/PublicApi/SigningRequests.php';
$signingMigration = 'database/migrations/2026_12_20_000021_create_signing_request_api.php';
// Functions that a later migration redefines: a mutant of an earlier definition changes nothing and survives.
$attemptsAndRequests = 'database/migrations/2026_12_21_000040_create_finalization.php';
$terminalCleanup = 'database/migrations/2026_12_21_000041_signed_attempts_terminal_cleanup.php';

$sanitized = 'app/Exceptions/SanitizedExceptionHandler.php';
// File, text, replacement and, when the isolated suites are not the ones that must notice, the tests that must.
/** @var list<array{0: string, 1: string, 2: string, 3?: list<string>}> $mutations */
$mutations = [
    // MVP-3 Part A hardening: Console throttle, rotation integrity, SQLSTATE of the limit, honest progress, safe example.
    [$throttle, 'if ($this->limiter->hit($key, $limit[\'seconds\']) > $limit[\'attempts\']) {', 'if (false) {', $consoleHttp],
    [$throttle, 'if ($bucket === self::EMERGENCY) {', 'if (false) {', $consoleHttp],
    [$throttle, 'return $found === null ? \'unknown\' : ', 'return ', $consoleHttp],
    ['app/Domain/Applications/DeveloperAccess.php', 'if ($tenant === null || $user === null || $membership === null) {', 'if (false) {', $developerTests],
    ['app/Domain/Applications/DeveloperAccess.php', "status = 'active' AND developer_access FOR SHARE\"", "status = 'active' AND developer_access\"", $developerTests],
    [$credentialsDomain, '$reason === CredentialRefusal::Secret ? null : $found->string(\'application_id\')', '$found->string(\'application_id\')', ['tests/Integration/PublicApiAuthTest.php']],
    [$throttle, '"console|$bucket|".User::profile($request)[\'id\']', '"console|$bucket"', $consoleHttp],
    [$credentialsDomain, 'count(last_used_at) > 0 AS used', 'count(*) > 0 AS used', $consoleHttp],
    [$quickStart, 'read -rs ', 'read -r ', $consoleHttp],
    [$applicationsMigration, 'FOREIGN KEY (tenant_id, application_id, rotated_from_id) REFERENCES application_credentials (tenant_id, application_id, id)', 'FOREIGN KEY (tenant_id, rotated_from_id) REFERENCES application_credentials (tenant_id, id)', $developerTests],
    [$applicationsMigration, "USING ERRCODE = 'SP001'", "USING ERRCODE = 'check_violation'", $developerTests],
    // MVP-3 Part B: application access, documents, idempotency, signing requests and entitlement.
    [$appAccess, 'if ($tenant === null || $owner === null || $membership === null || $application === null || $credential === null) {', 'if (false) {', $signingApi],
    [$appAccess, "AND environment = 'sandbox' AND (expires_at IS NULL OR expires_at > clock_timestamp()) AND ? = ANY (scopes) FOR SHARE", "AND environment = 'sandbox' AND (expires_at IS NULL OR expires_at > clock_timestamp()) AND ? <> '' FOR SHARE", $signingApi],
    [$appAccess, "AND environment = 'sandbox' AND (expires_at IS NULL OR expires_at > clock_timestamp()) AND ? = ANY (scopes) FOR SHARE", "AND environment = 'sandbox' AND (expires_at IS NULL OR expires_at > clock_timestamp()) AND ? = ANY (scopes)", $signingApi],
    [$documentPolicy, 'if ($linked === null) {', 'if (false) {', $signingApi],
    [$documentPolicy, "'SELECT 1 FROM application_documents WHERE tenant_id = ? AND application_id = ? AND document_id = ? FOR SHARE',\n            [\$application->tenantId, \$application->applicationId, \$documentId],", "'SELECT 1 FROM application_documents WHERE tenant_id = ? AND document_id = ? FOR SHARE',\n            [\$application->tenantId, \$documentId],", $signingApi],
    [$idempotency, "->bool('got')) {\n            throw DomainRefused::conflict('a request with this idempotency key is still running');\n        }\n        \$scope", "->bool('got') && false) {\n            throw DomainRefused::conflict('a request with this idempotency key is still running');\n        }\n        \$scope", $signingApi],
    [$idempotency, "if (! hash_equals(\$row->string('content'), \$contentHmac)) {", 'if (false) {', $signingApi],
    [$idempotency, 'AND expires_at <= clock_timestamp()", $scope);', 'AND false", $scope);', $signingApi],
    [$signingRequests, 'WHERE tenant_id = ? AND application_id = ? AND request_id = ?\',', 'WHERE tenant_id = ? AND ? <> \\\'\\\' AND request_id = ?\',', $signingApi],
    [$signingRequests, "\$state->string('status') !== 'awaiting_signer' || \$state->bool('expired')", "\$state->string('status') !== 'awaiting_signer'", $signingApi],
    [$signingRequests, "\$state->string('status') === 'closed' || \$state->bool('expired')", "\$state->string('status') === 'closed'", $signingApi],
    [$signingRequests, 'WHERE r.tenant_id = ? AND r.id = ? AND (a.application_id IS NOT NULL OR NOT ?::boolean) FOR NO KEY UPDATE OF r\',', 'WHERE r.tenant_id = ? AND r.id = ? AND (a.application_id IS NOT NULL OR NOT ?::boolean)\',', $signingApi],
    [$signingRequests, '$this->lockRequest($context->tenantId, $requestId, ofApplication: true);', '$this->lockRequest($context->tenantId, $requestId);', ['tests/Integration/InvitationTest.php']],
    [$signingRequests, "if (\$version->nullableString('archived_at') !== null) {", 'if (false) {', $signingApi],
    [$signingRequests, 'WHERE l.tenant_id = ? AND l.application_id = ? AND v.id = ? AND v.immutable_at IS NOT NULL FOR SHARE OF d\',', 'WHERE l.tenant_id = ? AND ? <> \\\'\\\' AND v.id = ? AND v.immutable_at IS NOT NULL FOR SHARE OF d\',', $signingApi],
    [$workflow, "a.status IN ('signing', 'reconciliation_required')", "a.status = 'reconciliation_required'", $journeyTests],
    [$entitlements, "if (\$this->usage(\$tenantId) >= config()->integer('signport.development_entitlement_credits')) {", 'if (false) {', $signingApi],
    [$attemptsAndRequests, 'WHERE request_id = NEW.id AND expires_at > clock_timestamp()) THEN', 'WHERE request_id = NEW.id) THEN', $signingApi],
    [$signingMigration, "FOR EACH ROW EXECUTE FUNCTION signport_set_once('signer_membership_id');", "FOR EACH ROW EXECUTE FUNCTION signport_set_once('policy');", $signingApi],
    [$signingRequests, 'WHERE r.tenant_id = ? AND r.id = ? AND d.archived_at IS NULL FOR SHARE OF d', 'WHERE r.tenant_id = ? AND r.id = ? FOR SHARE OF d', $signingApi],
    [$signingMigration, "AND NOT response ?| ARRAY['signing_url', 'signer_email', 'token', 'secret']),", "AND response::text !~ 'signer_email'),", $signingApi],
    [$signingMigration, 'CREATE TRIGGER application_documents_keep BEFORE UPDATE OR DELETE', 'CREATE TRIGGER application_documents_keep BEFORE DELETE', $signingApi],
    // MVP-3 Part B corrections: upload outside the transaction, deployment, emergency revocation, archive, database backstops.
    [$apiDocuments, "                \$this->access->require(\$who, Scope::DocumentsWrite);\n\n                return \$this->idempotency->claim", '                return $this->idempotency->claim', $signingApi],
    [$apiDocuments, 'throw new AlreadyRecorded($repeat);', '', $signingApi],
    [$idempotency, 'SELECT pg_try_advisory_lock(hashtextextended(?, 0)) AS got', 'SELECT hashtextextended(?, 0) IS NOT NULL AS got', $signingApi],
    [$deployment, '$configured => $configured,', 'default => $configured,', $signingApi],
    [$deployment, 'in_array($value, self::KNOWN, true)', "\$value !== ''", $signingApi],
    ['app/Domain/Applications/DeveloperAccess.php', "\$evenSuspended ? 'suspended' : 'active'", "'suspended'", $developerTests],
    ['app/Domain/Applications/ApplicationCredentials.php', '$this->access->requireStill($context, evenSuspended: true);', '$this->access->requireStill($context);', $consoleHttp],
    [$library, "r.status IN ('open', 'awaiting_signer') ", "r.status = 'open' ", $signingApi],
    [$library, 'WHERE a.request_id = r.id AND a.expires_at <= clock_timestamp() ', 'WHERE a.request_id = r.id AND false ', $signingApi],
    [$signingMigration, "WHERE v.tenant_id = NEW.tenant_id AND v.id = NEW.document_version_id AND d.archived_at IS NULL\n                    FOR SHARE OF d) THEN", 'WHERE v.tenant_id = NEW.tenant_id AND v.id = NEW.document_version_id AND d.archived_at IS NULL) THEN', $signingApi],
    [$attemptsAndRequests, 'WHERE request_id = NEW.id AND claimed_at IS NOT NULL AND revoked_at IS NULL) THEN', 'WHERE request_id = NEW.id) THEN', $signingApi],
    [$attemptsAndRequests, "t.status = 'active' AND d.archived_at IS NULL\n                            AND (a.application_id IS NULL OR EXISTS (SELECT 1 FROM public.applications p\n                                WHERE p.tenant_id = a.tenant_id AND p.id = a.application_id AND p.status = 'active'))", 'true', $signingApi],
    [$signingMigration, "WHERE request_id = NEW.id AND state = 'reserved';", 'WHERE false;', $signingApi],
    [$signingMigration, 'WHERE request_id = NEW.signing_request_id AND expires_at <= clock_timestamp()) THEN', 'WHERE false) THEN', $signingApi],
    [$signingMigration, 'CREATE TRIGGER deployment_record_keep_all BEFORE TRUNCATE ON deployment_record', 'CREATE TRIGGER deployment_record_keep_all BEFORE TRUNCATE ON signing_usage', $signingApi],
    // MVP-3 Part A: developer access, application credentials and the public API guard.
    [$credentialsDomain, "if (! hash_equals(\$found->string('secret_hex'), \$computed)) {", 'if (false) {', $developerTests],
    [$credentialsDomain, "\$found->string('status') !== 'active' => CredentialRefusal::Revoked,", '', $developerTests],
    [$credentialsDomain, "\$found->bool('expired') => CredentialRefusal::Expired,", '', $developerTests],
    [$credentialsDomain, "\$found->string('application_status') !== 'active', ", '', $developerTests],
    [$credentialsDomain, "\$found->string('user_status') !== 'active', ", '', $developerTests],
    [$credentialsDomain, "AND m.status = \\'active\\' AND m.developer_access) AS developer_access", ') AS developer_access', $developerTests],
    [$credentialsDomain, "if (Row::of(\$row)->string('status') === 'revoked') {\n                return;\n            }\n            \$this->database->update(", '$this->database->update(', $developerTests],
    [$applicationsDomain, "AND status = 'active'\",\n                [\$context->userId, \$context->tenantId, \$applicationId],", "\",\n                [\$context->userId, \$context->tenantId, \$applicationId],", $developerTests],
    [$developerAccess, "t.status = 'active'\n               AND m.role = 'admin' AND m.status = 'active' AND m.developer_access\",", "t.status = 'active'\n               AND m.status = 'active' AND m.developer_access\",", $developerTests],
    [$developerAccess, "t.status = 'active'\n               AND m.role = 'admin' AND m.status = 'active' AND m.developer_access\",", "t.status = 'active'\n               AND m.role = 'admin' AND m.status = 'active'\",", $developerTests],
    [$applicationAuth, '$this->limiter->hit($failures, 60) >', '0 >', $developerTests],
    [$applicationAuth, "\$this->limit('api-credential|'.\$principal->credentialId, config()->integer('signport.public_api_requests_per_minute_per_credential'));", '', $developerTests],
    [$applicationAuth, "\$this->limit('api-tenant|'.\$principal->tenantId, config()->integer('signport.public_api_requests_per_minute_per_tenant'));", '', $developerTests],
    [$apiHost, '!== ', '=== ', $developerTests],
    [$guard, "if (\$this->runtimeEnvironment === 'production' || \$this->configuredEnvironment === 'production') {", 'if (false) {'],
    [$guard, " || \$this->configuredEnvironment === 'production') {", ') {'],
    [$guard, " && \$this->configuredEnvironment === 'testing'", ''],
    [$guard, '&& ! $this->configurationCached;', ';'],
    [$guard, "null => 'operating mode missing or unknown',", 'null => null,'],
    [$guard, "Mode::Production => 'production mode',", 'Mode::Production => null,'],
    [$guard, "Mode::Prealpha => 'no recorded pre-alpha risk acceptance',", 'Mode::Prealpha => null,'],
    [$guard, "\$this->isTestingEnvironment() ? null : 'testing mode outside a testing environment'", 'null'],
    [$guard, '$this->stageGate->satisfies($action) ? null', 'true ? null'],
    [$guard, '?? ($this->serviceGate)()->refusalReason()', ''],
    [$guard, 'if ($reason !== null) {', "if (\$reason === 'x') {"],
    // ADR-0026: staging.
    [$guard, '$this->capabilityRefusalReason(Capability::CertificateSelection) ??', 'null ??', $isolated],
    [$guard, '?? $this->gateRefusalReason(AuthorizationAction::Issue)', '', $isolated],
    [$guard, "if (\$this->mode() !== Mode::Staging && \$this->runtimeEnvironment !== 'staging' && \$this->configuredEnvironment !== 'staging') {", 'if (true) {', $stagingTests],
    [$guard, "Mode::Staging => 'staging mode',", 'Mode::Staging => null,'],
    [$guard, "if (\$this->mode() !== Mode::Staging && (\$this->runtimeEnvironment === 'staging' || \$this->configuredEnvironment === 'staging')) {", 'if (false) {'],
    [$guard, "\$this->runtimeEnvironment === 'staging' || \$this->configuredEnvironment === 'staging'", "\$this->runtimeEnvironment === 'staging'"],
    [$guard, '$this->staging === null ? $refusal : $this->staging->refusalReason()', '$this->staging?->refusalReason()'],
    [$guard, ' || $this->mode() !== Mode::Staging || ! $capability->openInStaging()', ' || ! $capability->openInStaging()'],
    [$staging, "\$this->runtimeEnvironment !== 'staging' || ", ''],
    [$staging, " || \$this->configuredEnvironment !== 'staging'", ''],
    [$staging, '$this->debug !== false', '$this->debug === true'],
    [$staging, '! self::isPublicOrigin($this->issuerOrigin) || ', ''],
    [$staging, ' || ! self::isPublicOrigin($this->consoleOrigin)', ''],
    [$staging, '$this->issuerOrigin === $this->consoleOrigin', 'false'],
    [$staging, "\$this->apiOrigin !== null && \$this->apiOrigin !== ''", 'false'],
    [$staging, "! is_string(\$this->origins) || explode(',', \$this->origins) !== [\$this->issuerOrigin, \$this->consoleOrigin]", 'false'],
    [$staging, "\$this->registration !== 'closed'", 'false'],
    [$staging, '$this->laboratoryFinalization !== false', 'false'],
    [$staging, " && preg_match('/\\.(localhost|local|internal)\\z/', \$origin) !== 1", ''],
    [$engineSettings, 'if ($mode === Mode::Staging && ! self::isPrivateLiteral($host)) {', 'if (false) {'],
    [$gate, "return false;\n            }", "return true;\n            }"],
    [$gate, 'StageDependency::RestoreEnforcement, StageDependency::Issuance,', 'StageDependency::RestoreEnforcement,'],
    [$gate, 'AuthorizationAction::Consume, AuthorizationAction::Revoke => [...$base, StageDependency::Issuance],', 'AuthorizationAction::Consume, AuthorizationAction::Revoke => $base,'],
    [$renderer, '403, 419 => ErrorCode::Forbidden,', '403 => ErrorCode::Forbidden,'],
    [$renderer, '404, 405 => ErrorCode::NotFound,', '404 => ErrorCode::NotFound,'],
    [$renderer, "'message' => \$code->message(),", "'message' => \$e->getMessage(),"],
    [$correlation, 'count($values) !== 1 || preg_match(self::CANONICAL_UUID, $value) !== 1', 'false'],
    [$body, "str_starts_with(strtolower((string) \$request->headers->get('Content-Type')), 'multipart/')", 'false'],
    [$body, '$declared !== null && (int) $declared > $limit', 'false'],
    [$body, '$read === false || strlen($read) > $limit', 'false'],
    [$json, 'strlen($input) > $profile->maxBytes', 'false'],
    [$json, 'str_starts_with($input, "\xEF\xBB\xBF")', 'false'],
    [$json, "preg_match('//u', \$input) !== 1", 'false'],
    [$json, '$parser->offset !== $parser->length', 'false'],
    [$json, '$depth >= $this->profile->maxDepth', 'false'],
    [$json, '$depth >= $this->profile->maxDepth', '$depth > $this->profile->maxDepth'],
    [$json, "if (isset(\$seen['k:'.\$name])) {", 'if (false) {'],
    [$json, '$unit >= 0xDC00 && $unit <= 0xDFFF', 'false'],
    [$json, '$low < 0xDC00 || $low > 0xDFFF', 'false'],
    [$json, '! is_finite($value)', 'false'],
    [$json, "strpbrk(\$literal, '.eE') === false", 'true'],
    [$json, 'abs($value) <= self::MAX_SAFE_INTEGER', 'true'],
    [$json, '$this->profile->integersOnly && ! $safe', 'false'],
    [$profile, 'new self(6144, 64, true)', 'new self(6144, 64, false)'],
    [$profile, 'new self(6144, 64, true)', 'new self(60000, 64, true)'],
    [$base64, ' || self::encode($bytes) !== $text', ''],
    [$jcs, "ini_get('serialize_precision') !== '-1'", 'false'],
    [$jcs, '! array_is_list($value)', 'false'],
    [$jcs, "mb_convert_encoding(\$name, 'UTF-16BE', 'UTF-8')", '$name'],
    [$jcs, '! is_finite($value)', 'false'],
    [$jcs, '$point <= 21) {'.PHP_EOL.'            return $sign.$digits', '$point <= 20) {'.PHP_EOL.'            return $sign.$digits'],
    [$jcs, '$point > -6', '$point > -7'],
    [$verifier, 'strlen($compact) > self::MAX_COMPACT_LENGTH', 'false'],
    [$verifier, "! \$this->schemas->accepts('authorization/jws-header.schema.json', \$headerValue)", 'false'],
    [$verifier, 'strlen($signature) !== 64', 'false'],
    [$verifier, ' || $key->kid !== $kid', ''],
    [$verifier, '! $this->signatureValid($signature, $segments[1].\'.\'.$segments[2], $key)', 'false'],
    [$verifier, "! \$this->schemas->accepts('authorization/claims.schema.json', \$claims)", 'false'],
    [$verifier, 'JsonProfile::authorization()', 'JsonProfile::generic(6144)'],
    // ADR-0022: the typed selection verifier and its window.
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', "! \$this->schemas->accepts('authorization/selection-jws-header.schema.json', \$headerValue)", 'false'],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', "! \$this->schemas->accepts('authorization/selection-claims.schema.json', \$claims)", 'false'],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', '! JwsVerifier::signatureValid($signature, $segments[1].\'.\'.$segments[2], $key)', 'false'],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', ' || $key->kid !== $kid', ''],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', 'strlen($signature) !== 64', 'false'],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', '$decoded->exp <= $decoded->iat', 'false'],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', '$decoded->exp <= $decoded->nbf', 'false'],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', '$decoded->exp - $decoded->iat > self::MAX_LIFETIME_SECONDS', 'false'],
    ['app/Infrastructure/Cryptography/Jws/SelectionJwsVerifier.php', '$decoded->origin !== $decoded->iss', 'false'],
    ['app/Infrastructure/Cryptography/Jws/VerifiedSelectionJws.php', '$now < $this->claims->exp', '$now <= $this->claims->exp'],
    ['app/Infrastructure/Cryptography/Jws/VerifiedSelectionJws.php', '$now >= $this->claims->nbf - self::SKEW_SECONDS', 'true'],
    [$publicKey, "(\$details['ec']['curve_name'] ?? null) !== 'prime256v1'", 'false'],
    [$publicKey, "! \$schemas->accepts('authorization/jwks.schema.json#/\$defs/EcPublicJwk', \$jwk)", 'false'],
    [$signer, '$this->verifier->verify($compact,', '(static fn () => null)($compact,'],
    [$schemaValidator, '! $unrepresentable && ', ''],
    [$sealer, '$envelope[0] !== self::VERSION', 'false'],
    [$sealer, '|| $key->id !== $id', ''],
    [$sealer, '$nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);', '$nonce = str_repeat("\0", 24);'],
    [$context, ".pack('N', \$this->restoreEpoch)", '."\\0\\0\\0\\x03"'],
    [$context, '.Uuid::toBytes($this->jti)', ''],
    [$context, '.Uuid::toBytes($this->membershipId)', ''],
    [$context, '.Uuid::toBytes($this->installationId)', ''],
    [$context, '.Uuid::toBytes($this->authorizationId)', ''],
    [$context, '.Uuid::toBytes($this->tenantId)', ''],
    [$context, '.Uuid::toBytes($this->idempotencyRecordId)', ''],
    [$context, '.Uuid::toBytes($sealingKeyId)', ''],
    [$context, '! Uuid::isCanonical($uuid)', 'false'],
    [$sealer, '! Uuid::isCanonical($id)', 'false'],
    [$uuid, '/\\A[0-9a-f]{8}', '/[0-9a-f]{8}'],
    [$uuid, '[0-9a-f]{12}\\z/', '[0-9a-f]{12}/'],
    [$json, "substr(\$this->input, \$this->offset, 2) !== '\\\\u'", 'false'],
    [$json, "if (\$byte !== '\\\\') {", "if (\$byte === '') {"],
    [$jcs, '"\x08" => \'\\\\b\',', ''],
    [$jcs, "default => sprintf('\\\\u%04x', ord(\$match[0])),", 'default => $match[0],'],
    [$schemaValidator, '$unrepresentable = true;', '$unrepresentable = false;'],
    [$signer, 'throw new JwsIssuanceFailed($refused->reason);', 'throw $refused;'],
    [$publicKey, 'str_pad($bytes, 32, "\0", STR_PAD_LEFT)', '$bytes'],
    [$files, ' && posix_get_last_error() === self::ENOENT', ''],
    [$files, "(\$stat['mode'] & 0o077) !== 0 || ", ''],
    [$files, '($stat[\'mode\'] & self::TYPE_MASK) !== $type', 'false'],
    [$fence, "fopen(\$path, 'rbe')", "fopen(\$path, 'rb')"],
    [$fence, "\$turn = \$this->acquire(\$this->directory.'/'.self::TURNSTILE, \$mode, \$deadline);", '$turn = tmpfile();', $crash],
    [$fence, '$mode | LOCK_NB', 'LOCK_SH | LOCK_NB', $crash],
    [$fence, '! PrivateFiles::sameFile(fstat($handle), $named)', 'false', $crash],
    [$fence, 'hrtime(true) >= $deadline', 'false', $crash],
    [$keyring, '$this->files->assertDirectory("$this->directory/revoked");', '', $lifecycle],
    [$keyring, "(\$tombstone['kid'] ?? null) !== \$kid || ! is_string(\$reason)", 'false'],
    [$keyring, ' && $names !== []', ' && false'],
    [$keyring, '$missing !== array_slice(self::PARTS, count(self::PARTS) - count($missing))', 'false', $installation],
    [$signing, "// Unreadable change signals refuse every decision, whatever keys it needs.\n            \$this->keyring->generation();", '', $lifecycle],
    [$signing, '|| $this->keyring->isTombstoned($row->kid)) {', ') {', $crash],
    [$signing, ' || $this->keyring->isTombstoned($kid)', '', $crash],
    [$signing, ' && ! $this->keyring->isTombstoned($row->kid)', '', $crash],
    [$signing, ' || ! $row->isTrusted()', '', $lifecycle],
    [$signing, ' || $this->loadedAt !== $counters', '', $lifecycle],
    [$signing, '$key->publicKey->thumbprint() !== $row->thumbprint', 'false', $lifecycle],
    [$signing, ' || $key->thumbprint() !== $row->thumbprint', '', $public],
    [$signing, '$published === [] || ', '', $public],
    [$signingKey, ' && $this->verificationOpen', '', $lifecycle],
    [$keyStore, "'360 seconds'", "'300 seconds'", $lifecycle],
    [$administration, '>= self::MAX_PUBLISHABLE', '> self::MAX_PUBLISHABLE', $lifecycle],
    [$administration, '$this->keyring->writeTombstone($kid, $key->thumbprint, $reason->value);', '', $crash],
    [$administration, "if (\$refusal !== null) {\n            throw new KeyCommandRefused(\$refusal);", "if (false) {\n            throw new KeyCommandRefused('');", $lifecycle],
    [$administration, "\$this->checkpoints->reached('promote:committed');\n            \$this->keyring->advanceGeneration();", '', $lifecycle],
    [$administration, "            \$this->installations->advanceKeyGeneration();\n", '', $lifecycle],
    [$administration, '$key->status === KeyStatus::Revoked && ! in_array($key->kid, $tombstones, true)', 'false', $lifecycle],
    [$administration, 'in_array($key->kid, $tombstones, true) && ! $key->status->isTerminal()', 'false', $lifecycle],
    [$administration, '$key->status === KeyStatus::VerifyOnly && ! $key->verificationOpen', '$key->status === KeyStatus::VerifyOnly', $lifecycle],
    [$identity, '$configured->displayName !== $installation->displayName', 'false', $installation],
    [$identityConfiguration, '$local && $environment', 'false && $environment'],
    [$initialize, '! $this->keyring->isComplete() && $this->journal->exists()', 'false', $installation],
    [$installationGate, '$installation->serviceState !== ServiceState::Serving', 'false', $installation],
    [$journal, '$instanceId !== $installation->instanceId', 'false', $installation],
    [$journal, 'self::open($entries) !== null =>', 'false =>', $installation],
    [$journal, '!== $installation->restoreEpoch', '=== -1', $installation],
    [$journal, ' && $entry->restoreEpoch > $epoch', ''],
    [$journal, ' && ! isset($used[$entry->recoveryId])', ''],
    [$provider, 'if ($refusal !== null) {', 'if (false) {', $lifecycle],
    [$transport, "\$local || \$sslMode === 'verify-full'", 'true'],
    [$host, "strtolower((string) \$request->headers->get('Host')) !== \$host", 'false', $public],
    [$proxies, 'array_values($addresses)', 'array_values($listed)', $public],
    [$jwks, "throw new KeyringUnavailable('the signing keys cannot be read');", "throw new \\RuntimeException('x');", $public],
    [$renderer, ', $e instanceof KeyringUnavailable', '', $public],
    [$show, '{$status->value}', 'active', $shown],
    [$show, '{$key->thumbprint()}', '{$key->kid}', $shown],
    [$signing, '[$row->status, $this->publicKey($row)]', '[KeyStatus::Active, $this->publicKey($row)]', $shown],
    [$renderer, ', $e instanceof IdentityUnavailable', '', $public],
    // Domain tables (A2b): the constraints and triggers.
    [$schema, 'FOREIGN KEY (tenant_id, signer_membership_id) REFERENCES tenant_memberships (tenant_id, id)', 'FOREIGN KEY (signer_membership_id) REFERENCES tenant_memberships (id)', $schemaTests],
    [$schema, "'id', 'tenant_id', 'user_id'", "'id'", $schemaTests],
    [$schema, 'IF OLD.immutable_at IS NOT NULL THEN', 'IF false THEN', $schemaTests],
    [$attemptsAndRequests, "IF OLD.status IN ('failed', 'cancelled', 'expired', 'signed') THEN", 'IF false THEN', $schemaTests],
    [$attemptsAndRequests, 'IF OLD.integrity_hold AND NOT NEW.integrity_hold THEN', 'IF false THEN', $schemaTests],
    [$attemptsAndRequests, "('awaiting_consent', 'awaiting_signature'), ", "('awaiting_consent', 'awaiting_signature'), ('awaiting_consent', 'signing'), ", $schemaTests],
    [$terminalCleanup, "('reserved', 'bound'), ", "('reserved', 'bound'), ('historical', 'unresolved'), ", $schemaTests],
    [$terminalCleanup, "IS DISTINCT FROM 'awaiting_consent' THEN", 'IS NULL THEN', $schemaTests],
    [$schema, "IF (SELECT status FROM public.authorization_signing_keys WHERE id = NEW.signing_key_id FOR SHARE)\n                        IS DISTINCT FROM 'active' THEN", 'IF false THEN', $schemaTests],
    [$schema, "IF OLD.status <> 'issued' THEN", 'IF false THEN', $schemaTests],
    [$schema, "CHECK (expires_at > issued_at AND expires_at - issued_at <= interval '300 seconds'),", 'CHECK (expires_at > issued_at),', $schemaTests],
    [$schema, "IF EXISTS (SELECT 1 FROM public.local_authorizations WHERE signing_key_id = NEW.id AND status = 'issued') THEN", 'IF false THEN', $schemaTests],
    [$schema, "ELSIF OLD.outcome <> 'pending' THEN", 'ELSIF false THEN', $schemaTests],
    [$schema, "AND i.scope = 'attempt' AND o.attempt_id <> i.attempt_id", 'AND false', $schemaTests],
    [$schema, "AND OLD.occurred_at < clock_timestamp() - interval '90 days' THEN", 'THEN', $actions],
    [$schema, 'NEW.occurred_at := clock_timestamp();', '', $schemaTests],
    // Audit, revocation and the key lifecycle.
    [$recorder, 'if ($this->database->transactionLevel() === 0) {', 'if (false) {', $actions],
    [$recorder, '! in_array($name, self::DETAILS, true) || ', '', $actions],
    [$retention, 'if ($days < self::MINIMUM_DAYS) {', 'if (false) {', ['tests/Integration/DomainActionsTest.php']],
    [$revocation, "revocation_reason = ?, \"\n                .'sealed_response = NULL, sealed_response_key_id = NULL WHERE id = ?", "revocation_reason = ?, \"\n                .'id = id WHERE id = ?", $actions],
    [$administration, "            \$this->revokeAuthorizations(\$kid);\n            \$this->keyring->removePrivateKey(\$kid);", '            $this->keyring->removePrivateKey($kid);', $lifecycle],
    [$administration, 'while ($this->authorizations->keyHasIssued($kid)) {', 'if ($this->authorizations->keyHasIssued($kid)) {', $lifecycle],
    [$administration, "                    \$this->revokeAuthorizations(\$key->kid);\n", '', $lifecycle],
    [$administration, ' && ! $this->authorizations->keyHasIssued($key->kid);', ';', $lifecycle],
    [$administration, '$this->record(AuditEvent::KeyRetired, $key->kid);', '', $lifecycle],
    // Tenancy, documents, signing and consent.
    [$tenancy, "SELECT 1 FROM tenants WHERE id = ? AND status = 'active' FOR SHARE", 'SELECT 1 FROM tenants WHERE id = ? FOR SHARE', $actions],
    [$tenancy, "SELECT 1 FROM users WHERE id = ? AND status = 'active' FOR SHARE", 'SELECT 1 FROM users WHERE id = ? FOR SHARE', $actions],
    [$tenancy, "AND user_id = ? AND status = 'active' FOR SHARE", 'AND user_id = ? FOR SHARE', $actions],
    [$documents, "'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ?',\n                [\$actor->tenantId, \$attemptId, \$membership->id],", "'WHERE a.tenant_id = ? AND a.id = ?',\n                [\$actor->tenantId, \$attemptId],", $actions],
    [$originals, '|| ! hash_equals($sha256, hash(\'sha256\', $bytes))', '', $actions],
    [$originals, '! @link($temporary, $path)', '! @rename($temporary, $path)', $actions],
    [$workflow, "if (\$request->string('status') !== 'open') {", 'if (false) {', $actions],
    [$workflow, '$this->revocation->ofAttempt($actor->tenantId, $attemptId, AuthorizationRevocationReason::AttemptCancelled, ActorType::User, $actor->userId);', '', $actions],
    [$consent, 'if (! hash_equals($manifest->sha256, $shownSha256)) {', 'if (false) {', $actions],
    [$consent, "\$row->bool('integrity_hold') || ", '', $actions],
    [$consent, "\n            || \$row->int('restore_epoch') !== \$installation->restoreEpoch", '', $actions],
    [$consent, "\n            || \$row->int('integrity_generation') !== \$installation->integrityGeneration", '', $actions],
    [$consent, "! \$row->bool('preparation_usable')\n", "false\n", $actions],
    [$consent, "'SELECT status FROM signing_attempts WHERE tenant_id = ? AND id = ? AND signing_request_id = ? FOR NO KEY UPDATE',", "'SELECT status FROM signing_attempts WHERE tenant_id = ? AND id = ? AND signing_request_id = ?',", $concurrency],
    [$locks, "\$database->select('SELECT pg_advisory_xact_lock_shared(?)', [self::L0]);", '', $concurrency],
    // Review findings: values read after the locks, copied bindings, the hold and the cleanup guards.
    [$consent, "Locks::decision(\$this->database, function () use (\$actor, \$attemptId, \$shownSha256): void {\n            \$installation = \$this->servingInstallation();", "\$installation = \$this->servingInstallation();\n        Locks::decision(\$this->database, function () use (\$actor, \$attemptId, \$shownSha256, \$installation): void {", $concurrency],
    [$attemptsAndRequests, 'WHERE attempt_id = NEW.id AND certificate_sha256 <> NEW.certificate_sha256) THEN', 'WHERE false) THEN', $schemaTests],
    [$attemptsAndRequests, 'IF NEW.integrity_hold AND NEW.status <> OLD.status', 'IF false AND NEW.status <> OLD.status', $schemaTests],
    [$terminalCleanup, 'WHERE id = NEW.attempt_id AND certificate_sha256 <> NEW.certificate_sha256) THEN', 'WHERE false) THEN', $schemaTests],
    [$terminalCleanup, "AND p.request_state = 'bound' AND p.certificate_sha256 = a.certificate_sha256) THEN", ') THEN', $schemaTests],
    [$schema, 'FOREIGN KEY (tenant_id, attempt_id, manifest_sha256) REFERENCES consents (tenant_id, attempt_id, manifest_sha256),', '', $schemaTests],
    [$terminalCleanup, "'manifest'\n                        AND EXISTS (SELECT 1 FROM public.signing_attempts WHERE id = OLD.attempt_id AND status IN ('failed', 'cancelled', 'expired', 'signed')))", "'manifest')", $schemaTests],
    [$terminalCleanup, "'request_material'\n                        AND EXISTS (SELECT 1 FROM public.signing_attempts WHERE id = OLD.attempt_id AND status IN ('failed', 'cancelled', 'expired', 'signed')))", "'request_material')", $schemaTests],
    // A4a/A4b: the bounded Engine channel. Not listed, because no test can reach them: the boot check `P + tau + 300 < R`
    // (its largest left side, 2110, is below the smallest R, 3600) and `|| $deadline->expired()` in the recheck, which the
    // client's own monotonic deadline repeats before any write.
    // The bounded Engine channel, the durable dispatch protocol and the binding CAS.
    [$engineTransport, "'decode_content' => false,", "'decode_content' => true,"],
    [$engineTransport, "'proxy' => ['http' => null, 'https' => null, 'no' => ['*']],", ''],
    [$engineTransport, '->withoutRedirecting()', ''],
    [$engineTransport, "'verify' => \$this->settings->scheme === 'https' ? (\$this->settings->caBundle ?? true) : false,", "'verify' => false,"],
    [$engineTransport, 'strlen($body) > EngineSettings::MAX_REQUEST_BYTES', 'false'],
    // Reconciliation with the alternative A4 implementation: no hidden re-send, EXC-01 in a production environment.
    [$engineTransport, '$errno === 0 || $errno === 65', '$errno === 65'],
    [$engineTransport, '! $stats->hasResponse() && ', 'false && '],
    [$engineTransport, "            'on_stats' => self::refuseRetransmission(...),\n", ''],
    [$engineSettings, '$a === 127 || $a === 10 || ($a === 172 && $b >= 16 && $b <= 31) || ($a === 192 && $b === 168)', 'true'],
    // (The curl FRESH_CONNECT/FORBID_REUSE options are defence in depth: each send builds a new client and handler, so
    // no idle connection exists to reuse today and deleting them is an equivalent mutant.)
    // ('expect' => false is not mutated: requests are capped at 256 KiB and Guzzle adds Expect only above 1 MiB, so the
    // mutant is equivalent; the option is defence in depth.)
    [$provider, '$this->app->make(OperatingMode::class)->capabilityRefusalReason(Capability::CertificateInspection) === null ? $this->app->make(OperatingMode::class)->mode() : null,', '$this->app->make(OperatingMode::class)->mode(),'],
    [$engineClient, "'Preparation', \$correlationId, ['Idempotency-Key' => \$idempotencyKey]", "'Preparation', \$correlationId, []"],
    [$engineClient, "['Idempotency-Key' => \$idempotencyKey],\n            static fn", "[],\n            static fn"],
    [$engineClient, '|| $attempt >= self::SAFE_RETRIES', ''],
    // MVP-5 preparation: completion and validation answers are bound to the request and never contradict themselves.
    [$engineClient, '$value->preparationId === $preparationId && ', ''],
    [$engineTransport, '#[SensitiveParameter] ?string $body', '?string $body'],
    [$engineClient, '#[SensitiveParameter] ?string $body', '?string $body'],
    [$engineClient, ' && $value->attemptId === $request->attemptId', ''],
    [$engineClient, "\$value->artifactRef === 'artifacts/'.\$preparationId.'/'.\$value->artifactSha256.'.bin'", 'true'],
    [$engineClient, '$value->validationId === $validationId && ', ''],
    [$engineClient, ' && $value->artifactSha256 === $expectedArtifactSha256', ''],
    [$engineClient, ' || ($bound !== null && ! $bound($value))', ''],
    [$engineClient, '[200], [...self::COMMON_ERRORS, 404, 409, 410, 413, 503]', '[200], [...self::COMMON_ERRORS, 404, 410, 413, 503]'],
    [$engineClient, '[202], [...self::COMMON_ERRORS, 413, 503]', '[200, 202], [...self::COMMON_ERRORS, 413, 503]'],
    [$engineClient, "\$this->requireValid('CompletePreparationRequest', \$body);", ''],
    [$engineClient, "\$this->requireValid('CreateValidationRequest', \$body);", ''],
    [$validationReport, "if ((\$this->status === 'completed') !== (\$this->decision !== null)) {", 'if (false) {'],
    [$validationReport, "if (\$signature->decision !== 'valid') {", 'if (false) {'],
    [$validationReport, "if (\$check['status'] !== 'passed'", 'if (false'],
    [$validationReport, "&& in_array(\$dimension, ['policy', 'timestamp'], true)", ''],
    [$validationReport, 'return $this->signatures !== [];', 'return true;'],
    [$timing, 'return $this->operationDeadline + self::HTTP_MARGIN;', 'return $this->operationDeadline;', $dispatch],
    [$timing, 'return $this->retention - self::RETENTION_MARGIN;', 'return $this->retention;', $dispatch],
    [$timing, 'random_int(0, 200) / 1000.0', 'random_int(0, 400) / 1000.0', $dispatch],
    [$material, 'if (! hash_equals($expectedBodySha256, $request->bodySha256())) {', 'if (false) {', $dispatch],
    [$dispatcher, "if (\$dispatch === null || Row::of(\$dispatch)->string('outcome') !== 'pending') {", 'if ($dispatch === null) {', $dispatchCrash],
    [$dispatcher, "|| ! \$window->bool('retained'))) {", ')) {', $dispatch],
    [$dispatcher, "\$window->bool('before_horizon') && \$window->bool('retained') && \$this->createRefusal", "\$window->bool('retained') && \$this->createRefusal", $dispatchCrash],
    [$dispatcher, "if (! \$this->recheck(\$tenantId, \$attemptId, \$claim, 'create', \$deadline)) {", "if (\$deadline->expired() || ! \$this->recheck(\$tenantId, \$attemptId, \$claim, 'create', \$deadline)) {", $dispatch],
    [$dispatcher, "\$this->outcomes->requireReconciliation(\$tenantId, \$attemptId, 'idempotency_conflict');", '', $dispatch],
    [$dispatcher, "if (\$status === 429) {\n                \$this->classify(\$claim->dispatchId, 'retry_later', 429, \$code, \$tenantId, \$attemptId);\n\n                return DispatchVerdict::retry(\$reply->retryAfterSeconds);\n            }\n            if (\$status === 409)", 'if ($status === 409)', $dispatch],
    [$dispatcher, "AND id <> ? AND outcome IN ('pending', 'unknown') LIMIT 1", "AND id <> ? AND outcome IN ('pending') LIMIT 1", $dispatch],
    [$dispatcher, 'if ($other) {', 'if (false) {', $dispatch],
    [$dispatcher, 'if ($wait >= $deadline->remaining()) {', 'if (false) {', $dispatch],
    [$dispatcher, '|| ($reply->kind === ReplyKind::Invalid && ($status === null || $status < 400))) {', ') {', $dispatch],
    [$binding, 'private const int MIN_ENGINE_LIFE = 60;', 'private const int MIN_ENGINE_LIFE = 0;', $dispatch],
    [$binding, "|| \$answer->status !== 'prepared') {", ') {', $dispatch],
    [$binding, "|| \$attempt->bool('integrity_hold')", '', $dispatch],
    [$binding, '|| $attempt->int(\'state_version\') !== $expectedStateVersion', '', $dispatch],
    [$binding, "\$this->outcomes->openIncident(\$tenantId, \$attemptId, 'second_preparation');", '', $dispatch],
    [$binding, '! hash_equals((string) $attempt->nullableString(\'certificate_sha256\'), $answer->certificateSha256)', 'false', $dispatch],
    [$dispatcher, "? null : 'no creation can be in progress';", '? null : null;', $dispatch],
    [$dispatcher, "if (\$attempt->bool('integrity_hold') || \$tenant", 'if (false || $tenant', $dispatch],
    [$dispatcher, "\$this->outcomes->requireReconciliation(\$tenantId, \$attemptId, 'invalid_engine_response');", '', $dispatch],
    [$dispatcher, "\$this->outcomes->requireReconciliation(\$tenantId, \$attemptId, 'request_material_unusable');", '', $dispatch],
    [$dispatcher, 'if ($this->database->transactionLevel() !== 0) {', 'if (false) {', $dispatch],
    [$binding, "\$this->outcomes->requireReconciliation(\$tenantId, \$attemptId, 'binding_mismatch');", '', $dispatch],
    [$dispatcher, " AND id::text <> coalesce(?, '') LIMIT 1", ' LIMIT 1', $dispatch],
    [$dispatcher, "if (\$prep->nullableString('cancel_requested_at') === null) {", 'if (false) {', $dispatch],
    [$dispatcher, "!== 'active'\n                || \$attempt->int('integrity_generation')", "!== 'active'\n                || false", $dispatch],
    // A5 issuance, replay, session and the transport classification it relies on.
    [$issuance, "if (\$row->string('request_status') !== 'open') {", 'if (false) {', $issuanceTests],
    [$issuance, "|| in_array('consumed', \$context->authorizationStatuses, true)", '', $issuanceTests],
    [$issuance, "\$this->requireFreshObservation(\$request, \$observation, IssuanceRefusal::PreparationExpired);\n        \$instant", '$instant', $issuanceTests],
    [$issuance, "\$this->requireFreshObservation(\$request, \$observation, IssuanceRefusal::Conflict);\n        if (\$authorization->string('status')", "if (\$authorization->string('status')", $issuanceTests],
    [$issuance, '$this->consent($context, IssuanceRefusal::Conflict);', '', $issuanceTests],
    [$issuance, "hash('sha256', \$canonical) === \$sha256", 'true', $issuanceTests],
    [$issuance, 'if ($instant < $context->newestIssuedMicros || $this->clock->regressed($instant)) {', 'if (false) {', $issuanceTests],
    [$issuance, "\$byPreparation = \$row->int('preparation_end') - 30;", "\$byPreparation = \$row->int('preparation_end');", $issuanceTests],
    [$issuance, "\$byAttempt = \$row->int('attempt_end') - 10;", "\$byAttempt = \$row->int('attempt_end');", $issuanceTests],
    [$issuance, 'if ($expiresAt - $issuedAt < 30) {', 'if ($expiresAt - $issuedAt < 0) {', $issuanceTests],
    [$issuance, '$ttl > 300', '$ttl > 3000', $issuanceTests],
    [$issuance, '$this->authorizations->supersede($request->tenantId, $request->attemptId, $request->userId, $decision->string(\'instant\'));', '', $issuanceTests],
    [$issuance, "if (! \$authorization->bool('running')) {", 'if (false) {', $issuanceTests],
    [$issuance, "\$this->authorizations->ofAuthorization(\$request->tenantId, \$authorizationId, AuthorizationRevocationReason::Security,\n                \$row->string('instant'));", '', $issuanceTests],
    [$jsonRequest, '{16,128}', '{1,128}', $issuanceHttp],
    [$csrf, '! hash_equals($token, $sent)', 'false', $issuanceHttp],
    [$session, '|| ! $this->accounts->sessionCurrent($userId, $generation)', '', $issuanceHttp],
    [$engineTransport, "// No curl number is no proof of anything: some such failures happen after the request left (A4R-04).\n            return new TransportFailure(TransportFailureKind::Other);", 'return new TransportFailure(TransportFailureKind::RequestTooLarge);'],
    // A5 acceptance: claim integrity failures and the single decision instant.
    [$issuance, "throw new IssuanceIntegrityFailure('consent_inconsistent');", "throw new IssuanceRefused(IssuanceRefusal::Conflict, 'consent_inconsistent');", $issuanceTests],
    [$issuance, "throw new IssuanceIntegrityFailure('claims_rejected');", "throw new LogicException('claims');", $issuanceTests],
    [$issuance, "\$this->auditRefusal(\$request, AuditEvent::AuthorizationIntegrityFailed, 'INTERNAL_ERROR', \$failure->reason);", '', $issuanceTests],
    [$issuance, "\$request->userId, \$decision->string('instant'));", "\$request->userId, \$row->string('instant'));", $issuanceTests],
    [$revocation, "[\$decidedAt, \$reason->value, \$row->string('id'), \$decidedAt],", "[\$this->sample(), \$reason->value, \$row->string('id'), \$decidedAt],", $issuanceTests],
    [$issuance, "throw new IssuanceIntegrityFailure('origin_inconsistent');", '', $issuanceTests],
    // A7a observation witnesses, incident lifecycle and generation gate.
    [$observations, 'AND earliest_response_seq < ?', 'AND earliest_response_seq > ?', $observationTests],
    [$observations, 'AND latest_request_seq > ?', 'AND latest_request_seq < ?', $observationTests],
    [$observationOrder, "in_array(\$later, ['completed', 'failed'], true)", "in_array(\$later, ['completed', 'failed', 'cancelled'], true)", $observationTests],
    [$incidents, "'UPDATE installation SET integrity_generation = integrity_generation + 1'", "'UPDATE installation SET integrity_generation = integrity_generation'", $observationTests],
    [$incidentLifecycle, '&& ! $remediated', '&& false', $observationTests],
    // A6b admission, epoch, recovery history and finish checks.
    [$recoveryAdmission, "OR has_database_privilege(r.oid, current_database(), 'CONNECT')", '', $recoveryTests],
    [$recovery, '$this->journal->nextEpoch($installation->restoreEpoch)', '$installation->restoreEpoch + 1', $recoveryTests],
    [$recovery, 'EngineDispatcher::markStaleDispatchesUnknown($this->database, $epoch);', '', $recoveryTests],
    [$recovery, "WHERE d.outcome = 'pending' AND p.restore_epoch < ?", 'WHERE false AND p.restore_epoch < ?', $recoveryTests],
    // MVP-2 documents: ownership and tenant, authorization, limits, integrity and immutability.
    [$invitation, "if (! hash_equals(\$invited->string('signer_email_hmac'), \$this->emailHmac(\$email))) {", 'if (false) {', $invitationTests],
    [$invitation, 'AND email_verified_at IS NOT NULL', '', $invitationTests],
    [$invitation, "if (\$current === null || \$current->bool('expired')) {", 'if (false) {', $invitationTests],
    [$invitation, "VALUES (?, ?, ?, 'signer', 'active')", "VALUES (?, ?, ?, 'admin', 'active')", $invitationTests],
    [$invitation, "\$forYou = \$email !== null && hash_equals(\$found->string('signer_email_hmac'), \$this->emailHmac(\$email));", '$forYou = true;', $invitationTests],
    [$invitation, "\$this->database->selectOne(\"SELECT 1 FROM tenants WHERE id = ? AND status = 'active' FOR SHARE\", [\$tenantId]) ?? throw DomainRefused::notFound();", '', $invitationTests],
    [$sentRequests, 'if ($existing !== null) {', 'if (false) {', $invitationTests],
    [$sentRequests, '$this->entitlements->reserve($actor->tenantId, $id);', '', $invitationTests],
    [$workflow, "if (\$state->bool('ambiguous')) {", 'if (false) {', $journeyTests],
    [$workflow, "if (\$state->bool('expired') && ! \$state->bool('active')) {", 'if (false) {', $invitationTests],
    [$startAttempt, 'least(t0 + make_interval(secs => ?), ', 'greatest(t0 + make_interval(secs => ?), ', $journeyTests],
    // The candidate query's own NOT EXISTS is a pre-filter: the locked re-check below it and the database refuse alike (equivalent).
    [$entitlements, 'if ($held !== null) {', 'if (false) {', ['tests/Integration/InvitationRaceTest.php']],
    [$admission, "\$state->string('status') !== 'signing' => 'attempt_not_signing',", '', $journeyTests],
    [$admission, "\$state->bool('integrity_hold') => 'integrity_hold',", '', $journeyTests],
    // Not mutated: the attempt's restore_epoch arm. The consumed authorization carries the same epoch and refuses alike (equivalent).
    [$admission, "! \$state->bool('unexpired') => 'attempt_expired',", '', $journeyTests],
    [$admission, "! \$state->bool('same_version') || ! \$state->bool('unarchived') => 'document_not_eligible',", '', $journeyTests],
    [$admission, "! \$state->bool('within_deadline') => 'request_expired',", '', $journeyTests],
    [$admission, "return Row::of(\$received)->string('signature_sha256') === \$hash ? false", 'return true ? false', $journeyTests],
    [$ownSigning, 'return $winner ?? throw $refused;', 'throw $refused;', $raceTests],
    [$ownSigning, 'AND signer_membership_id = ? AND purpose_code', 'AND ? IS NOT NULL AND purpose_code', $raceTests],
    [$ownSigning, "status = 'open' AND self_requested", "status = 'open'", $raceTests],
    [$workflow, '$selfRequested ? \'true\' : \'false\'', '\'false\'', $raceTests],
    [$workflow, 'if ($inserted !== 1) {', 'if (false) {', $raceTests],
    [$ownSigning, 'AND purpose_code = ? AND status', 'AND ? IS NOT NULL AND status', $raceTests],
    [$tenantContext, "return \$membership->role === 'admin' ? \$membership : throw DomainRefused::notFound();", 'return $membership;', $signerTests],
    [$signerAccess, "if (\$request->string('status') !== 'open' || \$request->bool('expired')) {\n                throw DomainRefused::notFound();", "if (false) {\n                throw DomainRefused::notFound();", $signerTests],
    [$signerAccess, "WHERE r.id = ? AND m.user_id = ? AND m.status = 'active' FOR SHARE OF t, m, r", "WHERE r.id = ? AND ? IS NOT NULL AND m.status = 'active' FOR SHARE OF t, m, r", $signerTests],
    [$signerAccess, "'FROM signing_requests r '\n        .\"JOIN tenants t ON t.id = r.tenant_id AND t.status = 'active' \"", "'FROM signing_requests r '\n        .\"JOIN tenants t ON t.id = r.tenant_id AND t.status IS NOT NULL \"", $signerTests],
    [$signerAccess, "WHERE m.user_id = ? AND r.status = 'open'", 'WHERE m.user_id = ?', ['tests/Integration/SignaturesHttpTest.php']],
    [$intake, '$this->access->authorize($actor, DocumentOperation::Create);', '$this->access->authorize($actor, DocumentOperation::Read);', $documentTests],
    [$intake, "if (\$row->nullableString('archived_at') !== null) {\n            throw DomainRefused::conflict('the document is archived');", "if (false) {\n            throw DomainRefused::conflict('the document is archived');", $documentTests],
    [$intake, 'if ($declaredBytes !== null && $declaredBytes !== $stored->sizeBytes) {', 'if (false) {', $documentTests],
    [$intake, "'SELECT display_label, archived_at FROM documents WHERE tenant_id = ? AND id = ?'", "'SELECT display_label, archived_at FROM documents WHERE ? IS NOT NULL AND id = ?'", $documentTests],
    [$library, "\$conditions = ['d.tenant_id = ?', ", "\$conditions = ['? IS NOT NULL', ", $documentTests],
    [$library, "'WHERE d.tenant_id = ? AND d.id = ?'", "'WHERE ? IS NOT NULL AND d.id = ?'", $documentTests],
    [$library, "'WHERE v.tenant_id = ? AND v.document_id = ? AND v.version_number = ?'", "'WHERE ? IS NOT NULL AND v.document_id = ? AND v.version_number = ?'", $documentTests],
    [$library, "'SELECT archived_at FROM documents WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE'", "'SELECT archived_at FROM documents WHERE ? IS NOT NULL AND id = ? FOR NO KEY UPDATE'", $documentTests],
    [$library, "\$this->tenancy->requireAdministrator(\$actor);\n            \$row = Row::of(\$this->database->selectOne(\n                'SELECT archived_at", "\$this->tenancy->requireActiveMembership(\$actor);\n            \$row = Row::of(\$this->database->selectOne(\n                'SELECT archived_at", $documentTests],
    [$library, 'if ($open !== null) {', 'if (false) {', $documentTests],
    [$library, '$this->audit->record(AuditEvent::DocumentDownloaded, $this->access->auditType($actor), $row->string(\'id\'), [\'kind\' => $kind]', '$this->audit->record(AuditEvent::DocumentVersionAdded, $this->access->auditType($actor), $row->string(\'id\'), []', $documentTests],
    [$library, "\$cursor !== null && preg_match('/\\A[0-9a-f]{8}", "\$cursor !== null && false && preg_match('/\\A[0-9a-f]{8}", $documentTests],
    [$originals, '|| ! hash_equals($sha256, hash(\'sha256\', $bytes))', '', $documentTests],
    [$originals, 'if ($total > $this->maxBytes) {', 'if ($total > $this->maxBytes + 1) {', $documentTests],
    [$originals, "if (\$total === 0) {\n                throw IngestRefused::empty();", "if (false) {\n                throw IngestRefused::empty();", $documentTests],
    [$originals, "if (\$header !== '%PDF-') {\n                throw IngestRefused::notPdf();", "if (false) {\n                throw IngestRefused::notPdf();", $documentTests],
    [$originals, "if (strlen(\$header) === 5 && \$header !== '%PDF-') {", 'if (false) {', $documentTests],
    [$originals, 'hash_update($hash, $chunk);', '', $documentTests],
    [$body, '$upload = UploadRoutes::matches($request);', '$upload = true;', $documentTests],
    [$body, "if (\$upload) {\n            return \$next(\$request);", "if (false) {\n            return \$next(\$request);", $documentTests],
    [$body, "(\$upload ? 'signport.max_document_bytes' : 'signport.max_body_bytes')", "(\$upload ? 'signport.max_body_bytes' : 'signport.max_document_bytes')", $documentTests],
    [$uploadRoutes, "if (\$request->getMethod() !== 'POST') {", 'if (false) {', $documentTests],
    [$uploadRoutes, 'if (preg_match($route, $path) === 1) {', 'if (preg_match($route, $path) !== 0 || true) {', $documentTests],
    [$uploadController, '$declared !== null && ctype_digit($declared) ? (int) $declared : null', 'null', $documentTests],
    [$uploadController, 'if ($this->limiter->tooManyAttempts($key,', 'if (false && $this->limiter->tooManyAttempts($key,', $documentTests],
    [$uploadController, "if (self::mediaType(\$request) !== 'application/pdf') {", 'if (false) {', $documentTests],
    [$fileController, "'X-Content-Type-Options' => 'nosniff',\n            'Cache-Control' => 'no-store, private',", "'Cache-Control' => 'no-store, private',", $documentTests],
    [$fileController, 'HeaderUtils::DISPOSITION_ATTACHMENT', 'HeaderUtils::DISPOSITION_INLINE', $documentTests],
    [$fileController, "'Cache-Control' => 'no-store, private',\n            'Cross-Origin", "'Cross-Origin", $documentTests],
    [$documentMigration, "'id', 'tenant_id', 'type_label_id', 'display_label', 'file_name', 'created_by_user_id', 'created_at');", "'id', 'tenant_id', 'type_label_id', 'display_label', 'created_by_user_id', 'created_at');", $documentTests],
    [$documentMigration, "FOR EACH ROW EXECUTE FUNCTION signport_set_once('archived_at');", "FOR EACH ROW EXECUTE FUNCTION signport_set_once('nothing');", $documentTests],
    [$documentMigration, 'FOR EACH ROW EXECUTE FUNCTION document_versions_archived_guard();', 'FOR EACH ROW WHEN (false) EXECUTE FUNCTION document_versions_archived_guard();', $documentTests],
    [$postSize, '&& UploadRoutes::matches($request) ?', '&& true ?', ['tests/Unit/ValidatePostSizeTest.php']],
    [$postSize, ': parent::handle($request, $next);', ': $next($request);', ['tests/Unit/ValidatePostSizeTest.php']],
    [$library, '! mb_check_encoding($search, \'UTF-8\')', 'false', $documentTests],
    [$pagesController, "&& mb_check_encoding(\$value, 'UTF-8') ? \$value : null;", '? $value : null;', $documentTests],
    // MVP-2 part B: what the pages show and archive.
    [$pagesController, "\$archived = \$request->query('estado') === 'arquivados';", '$archived = false;', $documentTests],
    [$pagesController, "'viewing' => in_array(\$viewing, \$numbers, true) ? \$viewing : (\$numbers[0] ?? 1),", "'viewing' => \$viewing,", $documentTests],
    [$homeController, 'private const int RECENT = 5;', 'private const int RECENT = 50;', $documentTests],
    // The identity of the writer: an application is never a person and is refused unless the policy allows it.
    [$access, '$this->applications->authorize($this->database, $who, $operation, $documentId);', '', $applicationTests],
    [$access, '$this->applications->created($this->database, $who, $documentId);', '', $applicationTests],
    [$access, 'ActorType::User : ActorType::Application', 'ActorType::User : ActorType::User', $applicationTests],
    [$access, '$who instanceof Actor ? $who->userId : $who->applicationId', '$who instanceof Actor ? $who->userId : $who->tenantId', $applicationTests],
    [$access, '$who instanceof Actor ? $who->userId : null', '$who instanceof Actor ? $who->userId : $who->tenantId', $applicationTests],
    [$access, '$this->tenancy->requireAdministrator($who)', '$this->tenancy->requireActiveMembership($who)', $documentTests],
    [$access, 'if ($this->database->transactionLevel() === 0) {', 'if (false) {', $applicationTests],
    [$denyPolicy, "?string \$documentId): void\n    {\n        throw DomainRefused::forbidden();", "?string \$documentId): void\n    {\n        return;", $applicationTests],
    [$denyPolicy, "ApplicationIdentity \$application, string \$documentId): void\n    {\n        throw DomainRefused::forbidden();", "ApplicationIdentity \$application, string \$documentId): void\n    {\n        return;", $applicationTests],
    [$intake, "\$documentId) !== 1) {\n            throw DomainRefused::notFound();\n        }\n        Locks::decision", "\$documentId) === 1) {\n            throw DomainRefused::notFound();\n        }\n        Locks::decision", $applicationTests],
    [$workerController, 'script-src $data; connect-src $data', "script-src 'self'; connect-src 'self'", $documentTests],
    [$workerController, "'Cross-Origin-Resource-Policy' => 'same-origin',", '', $documentTests],
    [$workerController, "'private, max-age=31536000, immutable'", "'public, max-age=31536000, immutable'", $documentTests],
    [$workerController, "\$code === false || \$code === ''", '$code === false', $documentTests],
    // AC-24: no database exception reaches a log or a console as it is.
    ['bootstrap/app.php', '$app->singleton(ExceptionHandler::class, SanitizedExceptionHandler::class);', '', $issuanceHttp],
    [$sanitized, 'if ($current instanceof PDOException) {', 'if ($current instanceof PDOException && $current === $e) {'],
    [$sanitized, '&& preg_match(\'/\A[0-9A-Z]{5}\z/\', $state) === 1', ''],
    [$sanitized, "error_log('signport: a database failure could not be logged');", 'throw $e;'],
    [$sanitized, "\$database = self::databaseFailure(\$e);\n        if (\$database === null) {\n            parent::reportThrowable",
        "\$database = null;\n        if (\$database === null) {\n            parent::reportThrowable"],
    [$sanitized, "\$database = self::databaseFailure(\$e);\n        if (\$database === null) {\n            parent::renderForConsole",
        "\$database = null;\n        if (\$database === null) {\n            parent::renderForConsole"],
];
// A separate list: one literal above PHPStan's size limit loses the shape of its entries.
$mutations = array_merge($mutations, [
    // A6a: consumption classification, commit outcomes and revocation.
    [$consume, '|| $claims->attemptId !== $request->attemptId', '', $consumeTests],
    [$consume, '|| $claims->certificateSha256 !== $request->certificateSha256', '', $consumeTests],
    [$consume, '|| $claims->signedAttributesDigestB64 !== $request->signedAttributesDigestB64', '', $consumeTests],
    [$consume, 'if ($claims->iss !== $installation->issuerOrigin ||', 'if (', $consumeTests],
    [$consume, 'AND l.claims_sha256 = ?\',', 'AND ? IS NOT NULL\',', $consumeTests],
    [$consume, 'if ($row->string(\'status\') === \'consumed\') {', 'if (false) {', $consumeTests],
    [$consume, 'if ($row->string(\'status\') === \'revoked\') {', 'if (false) {', $consumeTests],
    [$consume, 'if ($row->bool(\'regressed\')) {', 'if (false) {', $consumeTests],
    [$consume, 'if (! $row->bool(\'running\')) {', 'if (false) {', $consumeTests],
    [$consume, 'if (! $row->bool(\'started\')) {', 'if (false) {', $consumeTests],
    [$consume, 'if ($membershipId === null) {', 'if (false) {', $consumeTests],
    [$consume, 'if ($row->int(\'restore_epoch\') !== $installation->restoreEpoch) {', 'if (false) {', $consumeTests],
    [$consume, '$row->string(\'attempt_status\') !== \'awaiting_signature\' ||', '', $consumeTests],
    [$consume, '! $row->bool(\'unexpired\') ||', '', $consumeTests],
    [$consume, '|| $row->bool(\'integrity_hold\')', '', $consumeTests],
    [$consume, '|| $row->int(\'integrity_generation\') !== $installation->integrityGeneration', '', $consumeTests],
    [$consume, '|| $this->attempts->hasUnclearedIncident($tenant, $attempt)', '', $consumeTests],
    [$consume, '$row->nullableString(\'request_status\') !== \'open\' ||', '', $consumeTests],
    [$consume, '|| $row->bool(\'withdrawn\')', '', $consumeTests],
    [$consume, 'if (! $this->consentIntact($row)) {', 'if (false) {', $consumeTests],
    [$consume, '|| ! $row->bool(\'preparation_running\')', '', $consumeTests],
    [$consume, '"UPDATE signing_attempts SET status = \'signing\', state_version = state_version + 1 "', '"UPDATE signing_attempts SET state_version = state_version "', $consumeTests],
    [$consume, '"UPDATE local_authorizations SET status = \'consumed\', consumed_at = ?::timestamptz, consume_request_id = ?, "
            .\'sealed_response = NULL, sealed_response_key_id = NULL \'', '"UPDATE local_authorizations SET status = \'consumed\', consumed_at = ?::timestamptz, consume_request_id = ?, "
            .\'id = id \'', $consumeTests],
    [$consume, 'SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', 'SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ?', $consumeRaces],
    [$consume, '$outcome = $this->keys->decide(fn (): string|ConsumeRefused => $this->decide($request, $token, $marker, $deadline));', '$outcome = $this->decide($request, $token, $marker, $deadline);', $consumeRaces],
    [$consume, 'return $this->resolve($continuity, $token->claims->jti, $marker, $outcome, $deadline);', 'return $outcome[\'body\'];', $consumeRaces],
    [$consume, '|| ! $now->equals($original)', '', $consumeRaces],
    [$consume, 'if ($row->nullableString(\'marker\') !== $marker) {', 'if (false) {', $consumeRaces],
    [$consume, 'if ($row->string(\'status\') !== \'consumed\') {', 'if (false) {', $consumeRaces],
    [$consume, 'return $deadline->expired()
', 'return false
', $consumeRaces],
    [$consume, '} catch (PDOException) {', '} catch (\\LogicException) {', $consumeHttp],
    [$locks, "SET LOCAL lock_timeout = '2s';", "SET LOCAL lock_timeout = '9s';", $consumeHttp],
    [$continuity, '$row->string(\'recovery_id\'), $row->int(\'restore_epoch\'), $row->string(\'cluster\'),', '$row->string(\'cluster\'),', $consumeRaces],
    [$revoke, '\'WHERE l.id = ? AND m.user_id = ?\',', '\'WHERE l.id = ? AND ? IS NOT NULL\',', $consumeTests],
    [$revoke, 'if ($row->string(\'status\') === \'consumed\') {', 'if (false) {', $consumeTests],
    [$revoke, 'if ($row->bool(\'running\')) {', 'if (true) {', $consumeTests],
    [$revoke, 'return $clientKey === null ? $decide() : $this->keys->decide($decide);', 'return $decide();', $consumeRaces],
    [$records, 'return hash_equals($row->string(\'request_fingerprint\'), $fingerprint) ? $row : throw DomainRefused::idempotencyConflict();', 'return $row;', $consumeTests],
    [$renderer, '! $request->is(\'api/v1/local/authorizations/consume\') && $code->retryable()', '$code->retryable()', $issuanceHttp],
]);

$run = static function (string ...$tests) use ($root): int {
    exec(escapeshellarg(PHP_BINARY).' -d memory_limit=1G '.escapeshellarg("$root/vendor/bin/pest").' --colors=never '
        .'--test-directory=tests --stop-on-failure '.implode(' ', $tests).' 2>&1', $output, $status);

    return $status;
};
// A7b: the reconciliation catalogue.
$reconciler = 'app/Domain/Reconciliation/Reconciler.php';
$outcomes = 'app/Domain/Engine/AttemptOutcomes.php';
$reconciliationTests = ['tests/Integration/ReconciliationTest.php'];
$mutations = array_merge($mutations, [
    [$reconciler, "if (\$state !== 'serving') {", 'if (false) {', $reconciliationTests],
    [$reconciler, 'if ($this->operatingMode->modeRefusalReason() !== null) {', 'if (false) {', $reconciliationTests],
    [$reconciler, '$this->dispatcher->create($tenant, $attempt, 1);', '$this->dispatcher->create($tenant, $attempt);', $reconciliationTests],
    [$reconciler, 'AND EXISTS (SELECT 1 FROM engine_dispatches c', 'AND NOT EXISTS (SELECT 1 FROM engine_dispatches c', $reconciliationTests],
    [$reconciler, 'AND e.occurred_at > clock_timestamp() - make_interval(days => ?)', 'AND e.occurred_at > clock_timestamp() + make_interval(days => ?)', $reconciliationTests],
    [$outcomes, "if (\$row->string('status') === 'signing') {", 'if (false) {', $reconciliationTests],
    [$reconciler, '$this->dispatcher->delete($tenant, $attempt, 1)', '$this->dispatcher->delete($tenant, $attempt)', $reconciliationTests],
    [$reconciler, "AND d.outcome IN ('refused', 'conflict')", "AND d.outcome IN ('refused')", $reconciliationTests],
    [$reconciler, "'awaiting_consent', 'awaiting_signature', 'signing') AND a.expires_at > clock_timestamp()", "'awaiting_consent', 'awaiting_signature') AND a.expires_at > clock_timestamp()", $reconciliationTests],
    [$reconciler, 'private const int MATERIAL_DAYS = 30;', 'private const int MATERIAL_DAYS = 0;', $reconciliationTests],
    [$reconciler, '} catch (RuntimeException $failure) {', '} catch (\LogicException $failure) {', $reconciliationTests],
    [$outcomes, "\$code = \$row->bool('past') ? 'attempt_expired' : 'preparation_expired';", "\$code = 'attempt_expired';", $reconciliationTests],
    [$outcomes, '$this->revocation->ofAttempt($tenantId, $attemptId, AuthorizationRevocationReason::Security, ActorType::System, null);', '', $reconciliationTests],
    [$outcomes, "'WHERE tenant_id = ? AND attempt_id = ? AND cancel_requested_at IS NULL',\n            [\$tenantId, \$attemptId],\n        );\n        \$this->audit->record(AuditEvent::AttemptFailed", "'WHERE tenant_id = ? AND attempt_id = ? AND false',\n            [\$tenantId, \$attemptId],\n        );\n        \$this->audit->record(AuditEvent::AttemptFailed", $reconciliationTests],
    ['app/Console/Commands/Reconcile.php', "return \$report['failed'] === 0 ? self::SUCCESS : self::FAILURE;", 'return self::SUCCESS;', $reconciliationTests],
]);

// A9: the signer's attempt status page (plan §15.4, D-A10).
$statusView = 'app/Domain/Signatures/AttemptStatus.php';
array_push($mutations,
    [$statusView, "'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ?',", "'WHERE a.tenant_id = ? AND a.id = ? AND ?::text IS NOT NULL',", $issuanceHttp],
    [$statusView, "l.status = 'issued' AND l.expires_at <= clock_timestamp()", 'false', $issuanceHttp],
    [$statusView, 'if ($refusal !== null) {', 'if (false) {', $issuanceHttp],
);

// A9, AC-34: without the composite keys, request, document version and preparation could disagree within a tenant.
$composite = static fn (string $columns, string $references): string => "FOREIGN KEY ($columns)\n                    REFERENCES $references,";
array_push($mutations,
    [$schema, $composite('tenant_id, signing_request_id, document_version_id', 'signing_requests (tenant_id, id, document_version_id)'), '', $schemaTests],
    [$schema, $composite('tenant_id, attempt_id, signing_request_id, document_version_id', 'signing_attempts (tenant_id, id, signing_request_id, document_version_id)'), '', $schemaTests],
);

// A suite that already fails would report every mutation as killed.
// MVP-1: accounts, tokens, per-surface sessions and the personal workspace.
$accountTokens = 'app/Domain/Accounts/AccountTokens.php';
$accountService = 'app/Domain/Accounts/AccountService.php';
$workspaces = 'app/Domain/Accounts/Workspaces.php';
$credentials = 'app/Domain/Accounts/Credentials.php';
$surface = 'app/Http/Middleware/SelectSurface.php';
$webUser = 'app/Http/Middleware/RequireWebUser.php';
$accountsHttp = ['tests/Integration/AccountsHttpTest.php'];
$accountsRaces = ['tests/Integration/AccountsConcurrencyTest.php'];
$outbox = 'app/Infrastructure/Outbox/Outbox.php';
$tenancyAccounts = 'app/Domain/Tenancy/Accounts.php';
$restore = 'app/Domain/Installation/RestoreRecovery.php';
$surfaces = 'app/Http/Surfaces.php';
$mutations = array_merge($mutations, [
    [$tenancyAccounts, "AND status = 'active' AND session_generation = ?\"", "AND status = 'active' AND (session_generation = ? OR true)\"", $accountsHttp],
    [$accountService, 'RETURNING id", [$hash, $name, $email]', 'AND false RETURNING id", [$hash, $name, $email]', $accountsHttp],
    [$accountService, "if (! \$this->hasher->check(\$password, Row::of(\$found)->string('password'))) {\n                return self::WRONG_PASSWORD;", "if (false) {\n                return self::WRONG_PASSWORD;", $accountsHttp],
    [$accountService, 'if ($changed !== 1) {', 'if (false) {', $accountsHttp],
    [$outbox, "locked_until = NULL, last_error = NULL WHERE id = ? AND status = 'pending' AND attempts = ?", "locked_until = NULL, last_error = NULL WHERE id = ? AND status = 'pending' AND ? > 0", $accountsHttp],
    [$outbox, '[$code, $id, $attempts]) === 1;', '[$code, $id, $attempts]) >= 0;', $accountsHttp],
    [$restore, 'UPDATE account_tokens SET used_at = now() WHERE used_at IS NULL', 'UPDATE account_tokens SET used_at = now() WHERE false', $recoveryTests],
    [$surfaces, 'return self::origin($value) ?? throw new \\UnexpectedValueException(', 'return self::origin($value) ?: null; throw new \\UnexpectedValueException(', ['tests/Unit/SurfaceRoutingTest.php']],
    [$accountTokens, ' AND purpose = ? AND used_at IS NULL AND expires_at > now() RETURNING user_id', ' AND purpose = ? AND expires_at > now() RETURNING user_id', $accountsHttp],
    [$accountTokens, ' AND purpose = ? AND used_at IS NULL AND expires_at > now() RETURNING user_id', ' AND purpose = ? AND used_at IS NULL RETURNING user_id', $accountsHttp],
    [$accountTokens, ' AND purpose = ? AND used_at IS NULL AND expires_at > now() RETURNING user_id', ' AND used_at IS NULL AND expires_at > now() RETURNING user_id', $accountsHttp],
    [$accountTokens, 'WHERE user_id = ? AND purpose = ? AND used_at IS NULL\', [$userId, $purpose]);', 'WHERE false\', []);', $accountsHttp],
    // Not listed: `status = 'pending'` in the activation UPDATE (the locked SELECT before it already requires it), the token shape check in AccountTokens::spend (a malformed token cannot match a stored SHA-256 anyway; the
    // check only avoids a query), the dummy hash for an unknown address in AccountService::login (a timing equaliser that no
    // test can observe) and `email_verified_at IS NOT NULL` in the login query (an active user always has it: only
    // verification and the operator command activate an account).
    [$accountTokens, ' AND purpose = ? AND used_at IS NULL AND expires_at > now() RETURNING user_id', ' AND purpose = ? AND (used_at IS NULL OR true) AND expires_at > now() RETURNING user_id', $accountsRaces],
    [$accountService, "            \$this->workspaces->provisionPersonal(\$userId);\n            \$this->audit->record(AuditEvent::AccountEmailVerified", '            $this->audit->record(AuditEvent::AccountEmailVerified', $accountsHttp],
    [$accountService, "UPDATE users SET password = ?, session_generation = session_generation + 1 WHERE id = ? AND status = 'active'", "UPDATE users SET password = ? WHERE id = ? AND status = 'active'", $accountsHttp],
    [$accountService, 'UPDATE users SET password = ?, session_generation = session_generation + 1 WHERE id = ? RETURNING session_generation', 'UPDATE users SET password = ? WHERE id = ? RETURNING session_generation', $accountsHttp],
    [$accountService, 'UPDATE users SET session_generation = session_generation + 1 WHERE id = ?\', [$userId]);', 'UPDATE users SET session_generation = session_generation WHERE id = ?\', [$userId]);', $accountsHttp],
    [$accountService, "AND status = 'active' AND session_generation = ?\"", "AND status = 'active'\"", $accountsHttp],
    [$workspaces, 'ON CONFLICT (owner_user_id) DO NOTHING RETURNING id', 'RETURNING id', $accountsRaces],
    [$surface, 'if (strtolower((string) $request->headers->get(\'Host\')) !== $expected) {', 'if (false) {', $accountsHttp],
    [$surface, "config(['session.cookie' => \$this->surfaces->cookieName(\$surface)]);", '', $accountsHttp],
    [$webUser, '$session->get(self::SURFACE) === SelectSurface::of($request)', 'true', $accountsHttp],
    [$credentials, 'strlen($password) > self::MAX_PASSWORD_BYTES', 'false', ['tests/Unit/CredentialsTest.php']],
]);

// MVP-5 part A: finalization, publication and the private copy of the signed file.
$finalizer = 'app/Domain/Finalization/Finalizer.php';
$publication = 'app/Domain/Finalization/Publication.php';
$holderPolicy = 'app/Domain/Finalization/UnimplementedHolderPolicy.php';
$signedStorage = 'app/Infrastructure/Storage/SignedArtifactStorage.php';
$finalizationTests = ['tests/Integration/FinalizationTest.php'];
$signedStorageTests = ['tests/Integration/SignedArtifactStorageTest.php'];
$mutations = array_merge($mutations, [
    [$finalizer, "'invalid' => \$this->failAttempt(\$work, 'validation_invalid', AuditEvent::SignatureValidated),", "'invalid' => \$this->publish(\$work, \$state),", $finalizationTests],
    [$finalizer, 'private const int MAX_VALIDATION_ROUNDS = 3;', 'private const int MAX_VALIDATION_ROUNDS = 30;', $finalizationTests],
    // A late inconclusive report must be held on the pass that reads it.
    [$finalizer, "private function another(Work \$work, Row \$state): bool\n    {\n        if (\$this->expired(\$work)) {", "private function another(Work \$work, Row \$state): bool\n    {\n        if (false) {", $finalizationTests],
    [$finalizer, "if (\$state->bool('past_deadline') && \$state->string('state') !== 'validating') {", 'if (false) {', $finalizationTests],
    [$finalizer, 'if ($verdict === HolderVerdict::Missing) {', 'if (false) {', $finalizationTests],
    [$finalizer, 'if ($verdict === HolderVerdict::Mismatch) {', 'if (false) {', $finalizationTests],
    [$finalizer, "CompletionKind::Contradiction => \$this->hold(\$work, 'completion_contradiction'),", 'CompletionKind::Contradiction => $this->later($work, 2),', $finalizationTests],
    // Not mutated: the recorded-copy digest comparison in Finalizer::copyAndAsk. The artifact guard trigger refuses any other digest first (equivalent).
    // The publication check of the stored copy; the same hold also guards the completion and the copy.
    [$finalizer, "} catch (StorageProblem) {\n            return \$this->hold(\$work, 'artifact_mismatch');", "} catch (StorageProblem) {\n            return false;", $finalizationTests],
    [$finalizer, "|| \$answer->artifactRef !== 'artifacts/'.\$preparationId.'/'.\$answer->sha256.'.bin'", '', $finalizationTests],
    // An unknown answer that arrives after the window is held in the same pass: the window is read after the answer, not before the call.
    [$finalizer, 'self::MAX_UNKNOWN || $this->expired($work)', "self::MAX_UNKNOWN || \$state->bool('past_deadline')", $finalizationTests],
    [$holderPolicy, 'return $sandbox ? HolderVerdict::SandboxNotEnforced : HolderVerdict::Missing;', 'return HolderVerdict::SandboxNotEnforced;', $finalizationTests],
    // Not mutated: the mode list in UnimplementedHolderPolicy. A mode outside development and testing already fails `modeRefusalReason() === null` (equivalent).
    [$publication, 'if ($installation->serviceState !== ServiceState::Serving) {', 'if (false) {', $finalizationTests],
    [$publication, "|| \$a->bool('integrity_hold') || \$requestRow->string('status') !== 'open'", "|| \$requestRow->string('status') !== 'open'", $finalizationTests],
    [$publication, '|| $this->outcomes->hasUnclearedIncident($tenantId, $attemptId)) {', ') {', $finalizationTests],
    [$publication, "Row::of(\$report)->nullableString('decision') !== 'valid'", 'false', $finalizationTests],
    [$publication, "\$a->int('restore_epoch') !== \$installation->restoreEpoch || ", '', $finalizationTests],
    [$publication, "'reason' => 'holder_'.\$holder", "'reason' => 'holder_satisfied'", $finalizationTests],
    [$publication, 'if ($captured !== 1) {', 'if (false) {', $finalizationTests],
    [$signedStorage, "\$bytes === false || strlen(\$bytes) !== \$size || ! hash_equals(\$sha256, hash('sha256', \$bytes))", '$bytes === false || strlen($bytes) !== $size', $signedStorageTests],
    [$signedStorage, 'if ($total !== $size || ! hash_equals($sha256, hash_final($hash))) {', 'if ($total !== $size) {', $signedStorageTests],
    [$signedStorage, "|| \$size < 1 || \$size > \$this->maxBytes) {\n            throw new StorageProblem('the artifact file is not available');", "|| \$size < 1) {\n            throw new StorageProblem('the artifact file is not available');", $signedStorageTests],
    // A file swapped and swapped back is caught by the handle alone; one swapped after the open, by the second look.
    [$signedStorage, "[\$stat['dev'], \$stat['ino']] !== \$before[count(\$before) - 1]", 'false', $signedStorageTests],
    [$signedStorage, '|| self::inspect($root, $path) !== $before', '', $signedStorageTests],
    ['app/Domain/Engine/AttemptOutcomes.php', 'AND f.finalization_deadline > clock_timestamp(), false) AS finalizing', 'AND f.finalization_deadline > clock_timestamp() AND false, false) AS finalizing', $finalizationTests],
    ['app/Domain/PublicApi/RequestStatus.php', "\$request === 'closed' => 'signed',", "\$request === 'closed' => 'validating',", $finalizationTests],
]);

// MVP-5 part B: the read side of the outcome.
$signedResults = 'app/Domain/Finalization/SignedResults.php';
$resultsTests = ['tests/Integration/ResultsHttpTest.php'];
$mutations = array_merge($mutations, [
    [$signedResults, '$this->tenancy->requireLibraryAccess($actor);', '', $resultsTests],
    // Not mutated: `$state === 'signed' &&` in SignedResults::view. A published artifact exists only for a closed request with a signed attempt (database triggers), so `published` already implies `signed` (equivalent, defense in depth).
    [$signedResults, 'if ($this->identity->current()->serviceState !== ServiceState::Serving) {', 'if (false) {', $resultsTests],
    [$signedResults, 'if ($this->outcomes->hasUnclearedIncident($ref->tenantId, $found->string(\'attempt_id\'))) {', 'if (false) {', $resultsTests],
    // Not mutated: `r.status = 'closed'` in SignedResults::content. The join on a signed attempt and a published artifact already implies a closed request (equivalent, defense in depth).
    ['app/Domain/PublicApi/ApiResults.php', "'signed_document' => \$status === 'signed' ? ", "'signed_document' => ", ['tests/Integration/PublicApiResultsTest.php']],
    // Not mutated: the 409 on `statusOf(...) !== 'signed'` in ApiResults is covered by PublicApiResultsTest (a request that is not signed answers 409; an open incident of a signed one answers 503 from the download itself).
]);
// ADR-0022: the browser routes of the signing selection.
$bindingTests = ['tests/Integration/FinalizationBindingTest.php'];
$mutations = array_merge($mutations, [
    ['app/Providers/SignPortServiceProvider.php', "config('signport.lab_finalization') === true\n", "true\n", $bindingTests],
    ['app/Providers/SignPortServiceProvider.php', "\n                && \$this->app->make(OperatingMode::class)->modeRefusalReason() === null;", ';', $bindingTests],
]);
$adapterTests = ['tests/Contract/EngineFinalizationAdapterTest.php'];
$mutations = array_merge($mutations, [
    ['app/Infrastructure/Engine/EngineFinalizationAdapter.php', 'return self::neverReached($failure) ? CompletionResult::later() : CompletionResult::unknown();', 'return CompletionResult::unknown();', $adapterTests],
    ['app/Infrastructure/Engine/EngineFinalizationAdapter.php', '429, 503 => CompletionResult::later(),', '429, 503 => CompletionResult::unknown(),', $adapterTests],
    ['config/signport.php', 'is_string($value) && ctype_digit($value) ? (int) $value : $value', '$value', $bindingTests],
]);
$selectionTests = ['tests/Integration/SelectionHttpTest.php', 'tests/Integration/SelectionLedgerTest.php'];
$mutations = array_merge($mutations, [
    ['app/Domain/Signatures/BrowserSelection.php', '$configuration->get(\'signport.browser_selection\') !== true', 'false', $selectionTests],
    ['app/Domain/Signatures/SelectionLedger.php', '\'SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? AND signer_membership_id = ?\',', '\'SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? AND (signer_membership_id = ? OR true)\',', $selectionTests],
    ['app/Domain/Signatures/SelectionLedger.php', "AND signing_request_id = ? AND status = 'accepted'\",\n                [\$tenantId, \$requestId],\n            ) !== null;", "AND signing_request_id = ?\",\n                [\$tenantId, \$requestId],\n            ) !== null;", $selectionTests],
    ['app/Http/Controllers/Web/Signatures/SelectionController.php', '$this->limiter->hit($key, 60) > self::PER_MINUTE', 'false', $selectionTests],
    ['app/Http/Middleware/RequireBrowserSelection.php', 'BrowserSelection::requireOpen($this->configuration, $this->operatingMode);', '', $selectionTests],
    ['app/Http/Middleware/IssuerScheme.php', '$request->server->set(\'HTTPS\', \'on\');', '', ['tests/Integration/IssuerSchemeTest.php']],
    ['app/Http/Controllers/Web/Signatures/SelectionController.php', '$body instanceof JsonObject && $members === $expected', '$body instanceof JsonObject', $selectionTests],
    ['app/Http/Controllers/Web/Signatures/SelectionController.php', 'new HttpException(503) : new UnprocessableEntityHttpException(\'certificate refused\')', 'new UnprocessableEntityHttpException(\'certificate refused\') : new UnprocessableEntityHttpException(\'certificate refused\')', $selectionTests],
]);

// P3-D5: revocation, audit and invalidation of the selection.
$revocationTests = ['tests/Integration/SelectionRevocationTest.php'];
$signingTests = ['tests/Integration/SelectionHttpTest.php'];
$keyRevocation = 'app/Domain/Signatures/SelectionKeyRevocation.php';
$browserSigning = 'app/Domain/Signatures/BrowserSigning.php';
$ledger = 'app/Domain/Signatures/SelectionLedger.php';
$invalidation = 'app/Domain/Signatures/SelectionInvalidation.php';
$selectionKeys = 'database/migrations/2026_12_26_000047_bind_selections_to_their_key_and_allow_invalidation.php';
$mutations = array_merge($mutations, [
    [$ledger, '$keyId !== null && $this->keys->lockVerificationKey($keyId) !== null', 'true', $revocationTests],
    [$ledger, 'return $keyId === null;', 'return true;', $revocationTests],
    [$ledger, "! \$trusted => 'key_untrusted',", "false => 'key_untrusted',", $revocationTests],
    [$ledger, '$binding->expiresAt, $keyId, $key?->kid]', '$binding->expiresAt, null, null]', $revocationTests],
    [$ledger, ': $this->keys->decide(fn (): mixed => Locks::decision($this->database, $work));', ': Locks::decision($this->database, $work);', $revocationTests],
    [$ledger, "\$this->record(AuditEvent::SelectionSuperseded, \$userId, \$scope['tenant'], \$requestId, \$row->string('jti'), \$row->nullableString('kid'));", '', $revocationTests],
    [$ledger, '$this->record(AuditEvent::SelectionIssued, $userId, $binding->tenantId, $requestId, $binding->jti, $key?->kid);', '', $revocationTests],
    [$ledger, "\$this->record(AuditEvent::SelectionAccepted, \$userId, \$scope['tenant'], \$requestId, \$jti, \$kid);", '', $revocationTests],
    [$ledger, 'if ($reason !== null) {', 'if (false) {', $revocationTests],
    [$invalidation, 'if ($running !== null) {', 'if (false) {', $revocationTests],
    [$invalidation, " FOR NO KEY UPDATE', [\$requestId])", "', [\$requestId])", $revocationTests],
    [$invalidation, "status IN ('pending', 'accepted') RETURNING", "status IN ('accepted') RETURNING", $revocationTests],
    [$invalidation, "AND signing_request_id = ? AND status IN ('pending', 'accepted')", "AND (signing_request_id = ? OR true) AND status IN ('pending', 'accepted')", $revocationTests],
    [$invalidation, '$this->audit->record(AuditEvent::SelectionInvalidated,', '(static fn (...$unused) => null)(AuditEvent::SelectionInvalidated,', $revocationTests],
    ['app/Domain/Installation/Keys/SigningKeyring.php', 'return ! $row->status->isTerminal();', 'return true;', $revocationTests],
    ['app/Domain/Installation/Keys/SigningKeyring.php', 'return ! $row->status->isTerminal();', 'return $row->status !== KeyStatus::Revoked;', $revocationTests],
    ['app/Domain/Installation/Keys/SigningKeyring.php', ' || $this->keyring->isTombstoned((string) $kid)', '', $revocationTests],
    ['app/Domain/Engine/StartAttempt.php', '($boundKey !== $keyId || ! $usable)', 'false', $revocationTests],
    ['app/Domain/Engine/StartAttempt.php', '$this->operatingMode->mode() !== Mode::Testing', 'false', $revocationTests],
    ['app/Domain/Engine/StartAttempt.php', '$this->keys->decide(fn (): string|DomainRefused => $reserve(true))', '$reserve(true)', $revocationTests],
    ['app/Domain/Engine/StartAttempt.php', '$this->audit->record(AuditEvent::SelectionUseRefused,', '(static fn (...$unused) => null)(AuditEvent::SelectionUseRefused,', $revocationTests],
    ['app/Domain/Engine/StartAttempt.php', "'revoked' => 'invalidated',", '', $revocationTests],
    [$invalidation, '$named === null || Row::of($named)->string(\'jti\') !== $jti', 'false', $revocationTests],
    [$invalidation, "OR (status = 'revoked' AND jti = ?)", 'OR (false AND jti = ?)', $revocationTests],
    [$selectionKeys, "FOR EACH ROW EXECUTE FUNCTION signport_immutable('signing_key_id', 'kid');", "FOR EACH ROW EXECUTE FUNCTION signport_immutable('jti');", $revocationTests],
    [$selectionKeys, 'IF NEW.kid IS NOT NULL AND NEW.kid IS DISTINCT FROM bound THEN', 'IF false THEN', $revocationTests],
    [$selectionKeys, 'NEW.kid := bound;', '', $revocationTests],
    [$selectionKeys, 'AND NEW.revoked_at IS NOT NULL', '', $revocationTests],
    [$selectionKeys, 'AND NEW.revocation_reason IS NOT NULL AND NEW.settled_at', 'AND NEW.settled_at', $revocationTests],
    [$selectionKeys, ' AND NEW.settled_at IS NOT DISTINCT FROM OLD.settled_at THEN', ' THEN', $revocationTests],
    [$selectionKeys, 'IF EXISTS (SELECT 1 FROM public.signing_attempts', 'IF false AND EXISTS (SELECT 1 FROM public.signing_attempts', $revocationTests],
    // The signer's own withdrawal.
    [$invalidation, "if (\$status !== 'open') {", 'if (false) {', $revocationTests],
    [$invalidation, 'AND signer_membership_id = ? FOR NO KEY UPDATE', 'AND (signer_membership_id = ? OR true) FOR NO KEY UPDATE', $revocationTests],
    [$invalidation, '$userId === null ? ActorType::Operator : ActorType::User', 'ActorType::Operator', ['tests/Integration/SelectionHttpTest.php']],
    ['app/Console/Commands/InvalidateSelection.php', ' || $reason->isSystem()', '', $revocationTests],
    // The signer's page: attempt start, signature receipt and what a key revocation takes with it (ADR-0023).
    [$administration, "            \$this->selections->ofKey(\$kid);\n", '', $signingTests],
    [$administration, "            \$this->keyring->removePrivateKey(\$kid);\n            // After the private key: withdrawing waits on row locks, and its failure must not leave the file behind.\n            \$this->selections->ofKey(\$kid);", "            \$this->selections->ofKey(\$kid);\n            \$this->keyring->removePrivateKey(\$kid);", $signingTests],
    [$startAttempt, "if (\$application !== null && Row::of(\$application)->string('status') !== 'active') {", 'if (false) {', $signingTests],
    [$consume, 'if (! $applicationActive) {', 'if (false) {', $signingTests],
    [$administration, "                    \$this->selections->ofKey(\$key->kid);\n", '', $signingTests],
    [$keyRevocation, '$this->attempts->cancelForRevokedKey(', '(static fn (...$unused) => null)(', $signingTests],
    [$consume, 'if (! $selectionKeyUsable) {', 'if (false) {', $signingTests],
    [$browserSigning, 'if (! $this->selection->accepted($userId, $requestId)) {', 'if (false) {', $signingTests],
    [$browserSigning, '$this->dispatcher->create($tenantId, $attemptId, 1);', '', $signingTests],
    [$browserSigning, 'if (! hash_equals($bound, $certificateSha256)) {', 'if (false) {', $signingTests],
]);

/** @var list<array{0: string, 1: string, 2: string, 3?: list<string>}> $mutations */
$baselineSuites = [$accountsHttp, $accountsRaces, $isolated, $lifecycle, $crash, $installation, $public, $schemaTests, $actions, $concurrency, $dispatch, $dispatchCrash, $observationTests, $recoveryTests, $issuanceTests, $issuanceHttp, $reconciliationTests, $shown, $signingApi, $invitationTests, $journeyTests];
// SIGNPORT_MUTATE_MATCH=<regex> runs only the selected mutations and their baselines.
$only = getenv('SIGNPORT_MUTATE_MATCH');
if ($only !== false) {
    $pattern = "~$only~";
    if (trim($only) === '' || @preg_match($pattern, '') === false) {
        fwrite(STDERR, "SIGNPORT_MUTATE_MATCH must be a nonempty valid regular expression\n");
        exit(1);
    }
    $mutations = array_values(array_filter($mutations, static fn (array $m): bool => preg_match($pattern, $m[0].' '.$m[1].' '.$m[2]) === 1));
    if ($mutations === []) {
        fwrite(STDERR, "no mutations match SIGNPORT_MUTATE_MATCH\n");
        exit(1);
    }

    $baselineSuites = [];
    foreach ($mutations as $mutation) {
        $tests = $mutation[3] ?? $isolated;
        $baselineSuites[implode(' ', $tests)] = $tests;
    }
}
// Validate the entire selected inventory before spending time on any baseline or mutation.
foreach ($mutations as [$file, $from]) {
    if (substr_count((string) file_get_contents("$root/$file"), $from) !== 1) {
        fwrite(STDERR, "mutation text not found exactly once in $file: $from\n");
        exit(1);
    }
}
// SIGNPORT_MUTATE_SHARD=i/n runs every n-th mutation from the i-th, with the baselines they need, so CI can split the
// campaign into jobs that together run each mutation once. The inventory above is validated whole in every job.
$shard = (string) getenv('SIGNPORT_MUTATE_SHARD');
if ($shard !== '') {
    if (preg_match('#\A([1-9]\d?)/([1-9]\d?)\z#', $shard, $part) !== 1 || (int) $part[1] > (int) $part[2]) {
        fwrite(STDERR, "SIGNPORT_MUTATE_SHARD must be i/n with 1 <= i <= n\n");
        exit(1);
    }
    $mutations = array_values(array_filter($mutations, static fn (int $k): bool => $k % (int) $part[2] === (int) $part[1] - 1, ARRAY_FILTER_USE_KEY));
    $baselineSuites = [];
    foreach ($mutations as $mutation) {
        $tests = $mutation[3] ?? $isolated;
        $baselineSuites[implode(' ', $tests)] = $tests;
    }
}
if ($plan) {
    echo count($mutations)." selected mutation(s)\n";
    foreach ($baselineSuites as $tests) {
        echo 'Baseline: '.implode(' ', $tests)."\n";
    }
    exit(0);
}

foreach ($baselineSuites as $tests) {
    if ($run(...$tests) !== 0) {
        fwrite(STDERR, 'the unmutated suite fails: '.implode(' ', $tests)."\n");
        exit(1);
    }
}

$survivors = 0;
foreach ($mutations as $mutation) {
    [$file, $from, $to] = $mutation;
    $tests = $mutation[3] ?? $isolated;
    $path = "$root/$file";
    $original = (string) file_get_contents($path);
    try {
        file_put_contents($path, str_replace($from, $to, $original));
        $status = $run(...$tests);
    } finally {
        file_put_contents($path, $original);
    }
    echo ($status !== 0 ? 'killed   ' : 'SURVIVED ').basename($file).': '.str_replace("\n", ' ', $to)."\n";
    $survivors += $status === 0 ? 1 : 0;
}
echo count($mutations).' mutations, '.$survivors." survivor(s)\n";
exit($survivors === 0 ? 0 : 1);
