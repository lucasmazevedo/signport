<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Targeted mutation of the decision code (plan §20, §21). Each mutation must make the suite fail; a survivor or
// a mutation whose text no longer exists fails the run. The pinned runtime carries no coverage driver, so the
// mutations are listed explicitly instead of generated. Files are restored byte for byte.

$root = dirname(__DIR__);
$guard = 'app/Domain/Installation/OperatingMode.php';
$gate = 'app/Domain/Installation/StageGate.php';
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
$uuid = 'app/Infrastructure/Cryptography/Sealing/Uuid.php';

$mutations = [
    [$guard, "if (\$this->runtimeEnvironment === 'production' || \$this->configuredEnvironment === 'production') {", 'if (false) {'],
    [$guard, " || \$this->configuredEnvironment === 'production') {", ') {'],
    [$guard, " && \$this->configuredEnvironment === 'testing'", ''],
    [$guard, '&& ! $this->configurationCached;', ';'],
    [$guard, "null => 'operating mode missing or unknown',", 'null => null,'],
    [$guard, "Mode::Production => 'production mode',", 'Mode::Production => null,'],
    [$guard, "Mode::Prealpha => 'no recorded pre-alpha risk acceptance',", 'Mode::Prealpha => null,'],
    [$guard, "\$this->isTestingEnvironment() ? null : 'testing mode outside a testing environment'", 'null'],
    [$guard, "\$this->stageGate->satisfies(\$action) ? null : 'stage dependencies incomplete'", 'null'],
    [$guard, 'if ($reason !== null) {', "if (\$reason === 'x') {"],
    [$gate, "return false;\n            }", "return true;\n            }"],
    [$gate, 'private const array BUILD_COMPLETED = [];', 'private const array BUILD_COMPLETED = [StageDependency::ObservationAndIncidentGating, StageDependency::RestoreEnforcement, StageDependency::Issuance];'],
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
];

$survivors = 0;
foreach ($mutations as [$file, $from, $to]) {
    $path = "$root/$file";
    $original = (string) file_get_contents($path);
    if (substr_count($original, $from) !== 1) {
        fwrite(STDERR, "mutation text not found exactly once in $file: $from\n");
        exit(1);
    }
    try {
        file_put_contents($path, str_replace($from, $to, $original));
        exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg("$root/vendor/bin/pest").' --colors=never '
            .'--test-directory=tests tests/Unit tests/Feature tests/Contract 2>&1', $output, $status);
    } finally {
        file_put_contents($path, $original);
    }
    echo ($status !== 0 ? 'killed   ' : 'SURVIVED ').basename($file).': '.str_replace("\n", ' ', $to)."\n";
    $survivors += $status === 0 ? 1 : 0;
}
echo count($mutations).' mutations, '.$survivors." survivor(s)\n";
exit($survivors === 0 ? 0 : 1);
