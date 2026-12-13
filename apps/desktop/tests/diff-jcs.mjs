// SPDX-License-Identifier: GPL-3.0-or-later
// Differential test of the Desktop JCS against the Protocol's canonicalize over generated documents.
// Usage: node diff-jcs.mjs <dotnet> <SignPort.TestHost.dll> [count]
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '../../../packages/protocol/package.json'));
const { default: canonicalize } = await import(pathToFileURL(require.resolve('canonicalize')));
const [dotnet, testHost, countText = '20000'] = process.argv.slice(2);

// Deterministic xorshift, so a failure reproduces.
let state = 0x9e3779b97f4a7c15n;
const next = () => {
  state ^= (state << 13n) & 0xffffffffffffffffn;
  state ^= state >> 7n;
  state ^= (state << 17n) & 0xffffffffffffffffn;
  return state;
};
const below = (n) => Number(next() % BigInt(n));
const bits = new DataView(new ArrayBuffer(8));
const double = () => {
  for (;;) {
    bits.setBigUint64(0, next());
    const value = bits.getFloat64(0);
    if (Number.isFinite(value)) return value;
  }
};
const number = () =>
  [double, () => below(2000) - 1000, () => (below(2000000) - 1000000) / 1000, () => Number(`${1 + below(9)}e${below(61) - 30}`), () => 2 ** (below(140) - 70)][below(5)]();
const ranges = [[0, 0x20], [0x20, 0x7f], [0x7f, 0x800], [0xe000, 0x10000], [0x10000, 0x11000], [0x1f600, 0x1f650]];
const text = () =>
  Array.from({ length: below(8) }, () => {
    const [from, to] = ranges[below(ranges.length)];
    return String.fromCodePoint(from + below(to - from));
  }).join('');
const value = (depth) => {
  const kind = below(depth > 2 ? 4 : 6);
  if (kind === 0) return number();
  if (kind === 1) return text();
  if (kind === 2) return [true, false, null][below(3)];
  if (kind === 3) return number();
  if (kind === 4) return Array.from({ length: below(4) }, () => value(depth + 1));
  return Object.fromEntries(Array.from({ length: below(5) }, () => [text(), value(depth + 1)]));
};

const documents = Array.from({ length: Number(countText) }, () => [value(0), number()]);
const run = spawnSync(dotnet, [testHost, 'jcs'], {
  input: documents.map((d) => `${JSON.stringify(d)}\n`).join(''),
  encoding: 'utf8',
  maxBuffer: 256 * 1024 * 1024,
});
if (run.status !== 0) throw new Error(`test host failed: ${run.status} ${run.stderr}`);
const lines = run.stdout.split('\n');
let different = 0;
documents.forEach((document, index) => {
  if (lines[index] !== canonicalize(document)) {
    if (different < 5) console.error(`differs: ${canonicalize(document)}\n  got:   ${lines[index]}`);
    different += 1;
  }
});
if (different) throw new Error(`${different} of ${documents.length} documents differ`);
console.log(`canonicalized ${documents.length} documents identically to canonicalize`);
