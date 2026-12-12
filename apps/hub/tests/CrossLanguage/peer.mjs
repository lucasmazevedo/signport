// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
// Cross-language peer for the Hub tests: the Protocol reference implementations and canonicalize, driven
// line by line. One JSON request per input line, one JSON answer per output line.
import { createRequire } from 'node:module';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

const protocol = new URL('../../../../packages/protocol/', import.meta.url);
const from = (path) => import(new URL(path, protocol));
const require = createRequire(new URL('package.json', protocol));
const canonicalize = (await import(pathToFileURL(require.resolve('canonicalize')))).default;
const { parseStrictJson, decodeUtf8Strict } = await from('tests/support/strict-json.mjs');
const { decodeBase64UrlStrict, verifyLocalAuthorization } = await from('tests/support/reference-host-verifier.mjs');

const { consumeAndSign } = await import('./reference-consumer.mjs');

const accepts = (f) => {
  try {
    f();
    return true;
  } catch (error) {
    if (error.name !== 'StrictJsonError' && error.constructor.name !== 'StrictJsonError') throw error;
    return false;
  }
};

const modes = {
  jcs: ({ text }) => canonicalize(JSON.parse(text)),
  json: ({ b64, integerProfile, maxBytes, maxDepth }) =>
    accepts(() => parseStrictJson(decodeUtf8Strict(Buffer.from(b64, 'base64')), { integerProfile, maxBytes, maxDepth })),
  base64url: ({ text }) => decodeBase64UrlStrict(text)?.toString('base64') ?? null,
  // One host run over recorded inputs: what it sent, how often it signed and what it reports.
  consume: async ({ jws, ctx, response, fingerprint, wallSeconds, sinceResponseMs }) => {
    const sent = [];
    let signatures = 0;
    const result = await consumeAndSign({
      jws,
      ctx,
      send: (body) => {
        sent.push(body);
        if (response === null) throw new Error('timeout');
        return response;
      },
      fingerprint: () => fingerprint,
      wallSeconds: () => wallSeconds,
      sinceResponseMs: () => sinceResponseMs,
      signHash: () => { signatures += 1; },
    });
    return { result, sent, signatures };
  },
  verify: async ({ jws, ctx }) => {
    const result = await verifyLocalAuthorization(jws, ctx);
    return result.ok ? 'valid' : `${result.code}: ${result.detail}`;
  },
};

const mode = modes[process.argv[2]];
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  process.stdout.write(`${JSON.stringify(await mode(JSON.parse(line)))}\n`);
}
