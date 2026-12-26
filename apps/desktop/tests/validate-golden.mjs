// SPDX-License-Identifier: GPL-3.0-or-later
// Validates the host responses recorded in golden/responses.jsonl and golden/responses.protocol-2.jsonl against the
// protocol schemas.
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

// Protocol 2 (plan P3 §6.5): a host with the trust actions. Every line is validated in the protocol its envelope
// declares; the protocol-1 lines are exactly the conforming answers a pinned client may receive (getVersion and
// VERSION_UNSUPPORTED), and a protocol 2 line never carries VERSION_UNSUPPORTED (the schema refuses it).
const second = 'https://signport.invalid/schemas/v1/native/protocol-2/';
const results2 = {
  getCapabilities: 'GetCapabilitiesResult',
  getTrustStatus: 'GetTrustStatusResult',
  removeTrust: 'RemoveTrustResult',
};
const firstInDual = new Set(['getVersion', 'trustActionInProtocol1', 'noRequestIdInProtocol2', 'versionUnsupported']);
const dual = readFileSync(join(here, 'golden/responses.protocol-2.jsonl'), 'utf8').trimEnd().split('\n');
let checked2 = 0;
for (const line of dual) {
  const { name, response } = JSON.parse(line);
  if (response.protocol !== (firstInDual.has(name) ? 1 : 2)) throw new Error(`${name}: unexpected protocol ${response.protocol}`);
  const base = response.protocol === 1 ? native : second;
  const envelope = validatorFor(`${base}response.schema.json`);
  if (!envelope(response)) throw new Error(`${name}: ${JSON.stringify(envelope.errors)}`);
  if (response.success) {
    const definition = response.protocol === 1 ? results[name] : results2[name];
    if (!definition) throw new Error(`${name}: no result schema`);
    const result = validatorFor(`${base}results.schema.json#/$defs/${definition}`);
    if (!result(response.result)) throw new Error(`${name}: ${JSON.stringify(result.errors)}`);
  }
  checked2 += 1;
}
// A host with the trust actions but without the selection service answers selectCertificate as unavailable (its own file: the
// extension's dual-host test counts the lines of the file above).
for (const line of readFileSync(join(here, 'golden/responses.selection.jsonl'), 'utf8').trimEnd().split('\n')) {
  const { name, response } = JSON.parse(line);
  const envelope = validatorFor(`${second}response.schema.json`);
  if (response.protocol !== 2 || response.success || !envelope(response)) throw new Error(`${name}: ${JSON.stringify(envelope.errors)}`);
}
if (checked2 !== 18) throw new Error(`expected 18 protocol 2 golden responses, got ${checked2}`);
console.log(`validated ${checked} protocol 1 responses and ${checked2} responses of a dual-version host`);
