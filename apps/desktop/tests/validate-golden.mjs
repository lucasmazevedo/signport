// SPDX-License-Identifier: GPL-3.0-or-later
// Validates the host responses recorded in golden/responses.jsonl against the protocol schemas.
// Run from packages/protocol (for its pinned AJV): node ../../apps/desktop/tests/validate-golden.mjs
// It also validates certificate responses, successful and refused, that the built TestHost produces over
// synthetic certificates. Both default to the paths of this project; pass <dotnet> <SignPort.TestHost.dll> to override.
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
const [
  dotnet = join(here, '../.dotnet/dotnet'),
  testHost = join(here, 'SignPort.TestHost/bin/Release/net10.0/SignPort.TestHost.dll'),
] = process.argv.slice(2);
// In the order of SyntheticCatalog.Run: a missing or unexpected response fails the validation.
const expected = [
  ['listCertificates', 'ok'],
  ['listCertificates', 'ok'],
  ['readCertificate', 'ok'],
  ['readCertificate', 'CERT_NOT_FOUND'],
  ['readCertificate', 'INVALID_MESSAGE'],
  ['listCertificates', 'INVALID_MESSAGE'],
  ['listCertificates', 'INTERNAL_ERROR'],
  ['readCertificate', 'INTERNAL_ERROR'],
];
const run = spawnSync(dotnet, [testHost, 'catalog'], { encoding: 'utf8' });
if (run.status !== 0) throw new Error(`test host failed: ${run.error ?? run.status} ${run.stderr ?? ''}`);
const produced = run.stdout.trimEnd().split('\n');
const outcomes = produced.map((line) => {
  const { name, response } = JSON.parse(line);
  return [name, response.success ? 'ok' : response.error.code];
});
if (JSON.stringify(outcomes) !== JSON.stringify(expected)) {
  throw new Error(`unexpected certificate responses: ${JSON.stringify(outcomes)}`);
}
lines.push(...produced);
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
