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
