// SPDX-License-Identifier: GPL-3.0-or-later
// Validates the host responses recorded in golden/responses.jsonl against the protocol schemas.
// Run from packages/protocol (for its pinned AJV): node ../../apps/desktop/tests/validate-golden.mjs
// With <dotnet> <SignPort.TestHost.dll> it also validates certificate responses over synthetic certificates.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const protocol = join(here, '../../../packages/protocol');
const { validatorFor } = await import(pathToFileURL(join(protocol, 'tests/support/schemas.mjs')));
const native = 'https://signport.invalid/schemas/v1/native/';
const results = {
  getVersion: 'GetVersionResult',
  getCapabilities: 'GetCapabilitiesResult',
  listCertificates: 'ListCertificatesResult',
  readCertificate: 'ReadCertificateResult',
};

const lines = readFileSync(join(here, 'golden/responses.jsonl'), 'utf8').trimEnd().split('\n');
const [dotnet, testHost] = process.argv.slice(2);
if (testHost) {
  const run = spawnSync(dotnet, [testHost, 'catalog'], { encoding: 'utf8' });
  if (run.status !== 0) throw new Error(`test host failed: ${run.status} ${run.stderr}`);
  const produced = run.stdout.trimEnd().split('\n');
  if (produced.length !== 2) throw new Error('expected two certificate responses');
  for (const line of produced) {
    if (!JSON.parse(line).response.success) throw new Error(`refused: ${line}`);
  }
  lines.push(...produced);
}
let checked = 0;
for (const line of lines) {
  const { name, response } = JSON.parse(line);
  const envelope = validatorFor(`${native}response.schema.json`);
  if (!envelope(response)) throw new Error(`${name}: ${JSON.stringify(envelope.errors)}`);
  if (response.success) {
    const result = validatorFor(`${native}results.schema.json#/$defs/${results[name]}`);
    if (!result(response.result)) throw new Error(`${name}: ${JSON.stringify(result.errors)}`);
  }
  checked += 1;
}
console.log(`validated ${checked} responses`);
