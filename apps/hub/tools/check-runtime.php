<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Exact, fail-closed capability check of the reviewed derived PHP runtime (S-7b).
// Run inside the image: php tools/check-runtime.php

$expected = [
    'php' => '8.4.29',
    'openssl_prefix' => 'OpenSSL 3.5.10 ',
    'modules' => [
        'Core', 'ctype', 'curl', 'date', 'dom', 'fileinfo', 'filter', 'hash', 'iconv', 'intl', 'json', 'libxml',
        'mbstring', 'mysqlnd', 'openssl', 'pcre', 'PDO', 'pdo_pgsql', 'pdo_sqlite', 'Phar', 'posix', 'random',
        'readline', 'Reflection', 'session', 'SimpleXML', 'sodium', 'SPL', 'sqlite3', 'standard', 'tokenizer',
        'xml', 'xmlreader', 'xmlwriter', 'Zend OPcache', 'zlib',
    ],
];

$failures = [];
$check = function (string $name, bool $ok, string $actual) use (&$failures): void {
    echo ($ok ? 'ok   ' : 'FAIL ').$name.': '.$actual.PHP_EOL;
    if (! $ok) {
        $failures[] = $name;
    }
};

$check('php version', $expected['php'] === PHP_VERSION, PHP_VERSION);
$check('openssl version', str_starts_with(OPENSSL_VERSION_TEXT, $expected['openssl_prefix']), OPENSSL_VERSION_TEXT);

$modules = array_filter(get_loaded_extensions(), 'is_string');
sort($modules);
$wanted = $expected['modules'];
sort($wanted);
$missing = array_diff($wanted, $modules);
$extra = array_diff($modules, $wanted);
$check('module set', $missing === [] && $extra === [], 'missing=['.implode(',', $missing).'] extra=['.implode(',', $extra).']');

// PHP's own diagnostics must never reach a response body (they would break the JSON error contract).
foreach (['display_errors', 'display_startup_errors', 'html_errors'] as $setting) {
    $check($setting.' off', in_array(strtolower((string) ini_get($setting)), ['', '0', 'off'], true), var_export(ini_get($setting), true));
}
// Approved limits of the derived image: the declared body size ValidatePostSize accepts (the 20 MiB of the document
// upload route; LimitRequestBody keeps every other route at 64 KiB), no PHP file uploads, and errors go to the log.
$check('post_max_size', ini_get('post_max_size') === '128K', var_export(ini_get('post_max_size'), true));
$check('file_uploads off', in_array(strtolower((string) ini_get('file_uploads')), ['', '0', 'off'], true), var_export(ini_get('file_uploads'), true));
$check('log_errors on', in_array(strtolower((string) ini_get('log_errors')), ['1', 'on'], true), var_export(ini_get('log_errors'), true));
$check('serialize_precision', ini_get('serialize_precision') === '-1', (string) ini_get('serialize_precision'));
$check('json float form', json_encode(0.1 + 0.2) === '0.30000000000000004', (string) json_encode(0.1 + 0.2));
$check('xchacha20-poly1305', function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt'), 'sodium');
$check('idn', idn_to_ascii('münchen.example', IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46) === 'xn--mnchen-3ya.example', 'intl '.INTL_ICU_VERSION);
$check('pdo pgsql driver', in_array('pgsql', PDO::getAvailableDrivers(), true), implode(',', array_filter(PDO::getAvailableDrivers(), 'is_string')));
$git = trim((string) shell_exec('command -v git'));
$check('git absent (no source fallback)', $git === '', $git === '' ? 'absent' : $git);
$unzip = trim((string) shell_exec('command -v unzip'));
$check('unzip present', $unzip !== '', $unzip);

// The whole installed Debian inventory, including dependencies of the pinned packages, equals the reviewed one.
$inventory = (string) shell_exec("dpkg-query -W -f='\${Package} \${Version}\n' | LC_ALL=C sort");
$reviewed = (string) file_get_contents(__DIR__.'/dpkg-inventory.txt');
$check('debian package inventory', $inventory !== '' && $inventory === $reviewed, count(explode("\n", trim($inventory))).' packages');

if ($failures !== []) {
    fwrite(STDERR, 'runtime check failed: '.implode(', ', $failures).PHP_EOL);
    exit(1);
}
echo 'runtime check passed'.PHP_EOL;
