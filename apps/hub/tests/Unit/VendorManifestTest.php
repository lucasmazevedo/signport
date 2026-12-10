<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

function manifestTool(array $arguments): array
{
    $process = proc_open(
        array_merge([PHP_BINARY, dirname(__DIR__, 2).'/tools/vendor-manifest.php'], $arguments),
        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
    );
    $out = stream_get_contents($pipes[1]).stream_get_contents($pipes[2]);

    return [proc_close($process), $out];
}

beforeEach(function (): void {
    $this->root = sys_get_temp_dir().'/vm-'.bin2hex(random_bytes(6));
    $this->vendor = $this->root.'/vendor';
    mkdir($this->vendor.'/acme/lib/src', 0755, true);
    file_put_contents($this->vendor.'/acme/lib/src/A.php', "<?php\n");
    file_put_contents($this->vendor.'/acme/lib/bin', "#!/bin/sh\n");
    chmod($this->vendor.'/acme/lib/bin', 0755);
    $this->sources = $this->root.'/sources.txt';
    expect(manifestTool(['create', $this->vendor, $this->sources])[0])->toBe(0);
});

afterEach(function (): void {
    exec('rm -rf '.escapeshellarg($this->root));
});

it('accepts the unchanged tree and is deterministic', function (): void {
    expect(manifestTool(['verify', $this->vendor, $this->sources])[0])->toBe(0);
    manifestTool(['create', $this->vendor, $this->root.'/again.txt']);
    expect(file_get_contents($this->root.'/again.txt'))->toBe(file_get_contents($this->sources));
});

it('rejects every kind of change to the reviewed tree', function (Closure $change, string $expected): void {
    $change($this->vendor);

    [$status, $output] = manifestTool(['verify', $this->vendor, $this->sources]);

    expect($status)->toBe(1)->and($output)->toContain($expected);
})->with([
    'tampered file' => [fn (string $v) => file_put_contents("$v/acme/lib/src/A.php", '<?php echo 1;'), 'changed acme/lib/src/A.php'],
    'extra file' => [fn (string $v) => file_put_contents("$v/acme/lib/evil.php", 'x'), 'unexpected acme/lib/evil.php'],
    'extra empty directory' => [fn (string $v) => mkdir("$v/acme/empty"), 'unexpected acme/empty'],
    'missing file' => [fn (string $v) => unlink("$v/acme/lib/src/A.php"), 'missing acme/lib/src/A.php'],
    'executable bit' => [fn (string $v) => chmod("$v/acme/lib/src/A.php", 0755), 'changed acme/lib/src/A.php'],
    'world writable' => [fn (string $v) => chmod("$v/acme/lib/src/A.php", 0666), 'world-writable'],
    'symlink leaving the tree' => [fn (string $v) => symlink('../../outside', "$v/acme/out"), 'symlink leaves the tree'],
    'absolute symlink' => [fn (string $v) => symlink('/etc/hostname', "$v/acme/abs"), 'symlink leaves the tree'],
    'directory symlink inside the tree' => [fn (string $v) => symlink('lib', "$v/acme/alias"), 'unexpected acme/alias'],
    'special file' => [fn (string $v) => posix_mkfifo("$v/acme/pipe", 0644), 'special file'],
    'hard link' => [fn (string $v) => link("$v/acme/lib/src/A.php", "$v/acme/lib/src/B.php"), 'multiply linked'],
]);

it('accepts only the declared generated entries', function (): void {
    file_put_contents($this->vendor.'/autoload.php', '<?php');
    $generated = $this->root.'/generated.txt';
    expect(manifestTool(['create-generated', $this->vendor, $this->sources, $generated])[0])->toBe(0)
        ->and(manifestTool(['verify', $this->vendor, $this->sources, $generated])[0])->toBe(0)
        ->and(manifestTool(['verify', $this->vendor, $this->sources])[0])->toBe(1);
});

it('rejects an unsafe or malformed manifest', function (string $line): void {
    file_put_contents($this->sources, "signport-vendor-manifest v1\n$line\n");

    expect(manifestTool(['verify', $this->vendor, $this->sources])[0])->toBe(1);
})->with(['traversal' => ["../x\tD"], 'absolute' => ["/etc\tD"], 'no tab' => ['abc']]);
