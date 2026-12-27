// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import { ID_BASE, ROOT, ajv, readJson } from './support/schemas.mjs';

const load = (name) => parse(readFileSync(join(ROOT, 'openapi', name), 'utf8'));
const engine = load('engine.v1.yaml');
const hub = load('hub-authorization.v1.yaml');
const METHODS = ['get', 'post', 'put', 'patch', 'delete'];

function operations(doc) {
  const ops = [];
  for (const [path, item] of Object.entries(doc.paths)) {
    for (const m of METHODS) if (item[m]) ops.push({ key: `${m.toUpperCase()} ${path}`, path, method: m, item, op: item[m] });
  }
  return ops;
}

const paramNames = (doc, { item, op }) =>
  [...(item.parameters ?? []), ...(op.parameters ?? [])].map((p) =>
    p.$ref ? doc.components.parameters[p.$ref.split('/').pop()].name : p.name,
  );

function externalRefs(node, out = []) {
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      if (k === '$ref' && typeof v === 'string' && !v.startsWith('#')) out.push(v);
      else externalRefs(v, out);
    }
  }
  return out;
}

describe('Engine OpenAPI (ADR-0014)', () => {
  it('is OpenAPI 3.1 with Apache-2.0 license', () => {
    expect(engine.openapi).toBe('3.1.0');
    expect(engine.info.license.identifier).toBe('Apache-2.0');
  });

  it('exposes exactly the canonical route set, without aliases', () => {
    const expected = [
      'POST /v1/pdf/preparations',
      'GET /v1/pdf/preparations/{preparation_id}',
      'POST /v1/pdf/preparations/{preparation_id}/complete',
      'DELETE /v1/pdf/preparations/{preparation_id}',
      'POST /v1/pdf/validations',
      'GET /v1/pdf/validations/{validation_id}',
      'POST /v1/certificates/inspect',
      'POST /v1/certificates/validate',
      'GET /v1/policies',
      'GET /v1/capabilities',
      'GET /health/live',
      'GET /health/ready',
    ];
    expect(operations(engine).map((o) => o.key).sort()).toEqual(expected.sort());
  });

  it('requires the bearer service token everywhere except health probes; mTLS is never an alternative (C-11)', () => {
    expect(engine.security).toEqual([{ serviceToken: [] }]);
    expect(Object.keys(engine.components.securitySchemes)).toEqual(['serviceToken']);
    expect(engine.components.securitySchemes.serviceToken).toMatchObject({ type: 'http', scheme: 'bearer' });
    expect(engine.info.description).toMatch(/never a substitute for the service token/);
    for (const o of operations(engine)) {
      if (o.path.startsWith('/health/')) expect(o.op.security, o.key).toEqual([]);
      else expect(o.op.security, o.key).toBeUndefined();
    }
  });

  it('declares SERVICE_UNAVAILABLE on every operation the Engine runs in an isolated worker (E10, L6)', () => {
    // a worker deadline, crash, startup failure or shutdown answers 503 SERVICE_UNAVAILABLE
    const isolated = [
      'POST /v1/pdf/preparations',
      'POST /v1/pdf/preparations/{preparation_id}/complete',
      'POST /v1/pdf/validations',
      'POST /v1/certificates/inspect',
      'POST /v1/certificates/validate',
    ];
    for (const key of isolated) {
      const o = operations(engine).find((x) => x.key === key);
      expect(o.op.responses['503'], key).toEqual({ $ref: '#/components/responses/Unavailable' });
    }
    expect(engine.components.responses.Unavailable.content['application/json'].schema.$ref).toBe(
      '../schemas/v1/errors.schema.json#/$defs/HttpError',
    );
  });

  it('declares exactly the responses each route can produce (E10-REV-07, E10-R2-03 audit)', () => {
    // 422 everywhere: a malformed X-Correlation-Id is refused before any route runs (R2-03)
    const errors = ['401', '403', '500'];
    const expected = {
      'POST /v1/pdf/preparations': ['201', ...errors, '409', '413', '422', '503'],
      'GET /v1/pdf/preparations/{preparation_id}': ['200', ...errors, '404', '422', '503'],
      'DELETE /v1/pdf/preparations/{preparation_id}': ['200', ...errors, '404', '409', '422', '503'],
      'POST /v1/pdf/preparations/{preparation_id}/complete': ['200', ...errors, '404', '409', '410', '413', '422', '503'],
      'POST /v1/pdf/validations': ['202', ...errors, '413', '422', '503'],
      'GET /v1/pdf/validations/{validation_id}': ['200', ...errors, '404', '422', '503'],
      'POST /v1/certificates/inspect': ['200', ...errors, '413', '422', '503'],
      'POST /v1/certificates/validate': ['200', ...errors, '413', '422', '503'],
      'GET /v1/policies': ['200', ...errors, '422'],
      'GET /v1/capabilities': ['200', ...errors, '422'],
      'GET /health/live': ['200', '403', '422', '429', '500'],
      'GET /health/ready': ['200', '403', '422', '429', '500', '503'],
    };
    for (const o of operations(engine)) {
      expect(Object.keys(o.op.responses).sort(), o.key).toEqual([...expected[o.key]].sort());
      for (const [code, response] of Object.entries(o.op.responses)) {
        if (code.startsWith('2') || (o.key === 'GET /health/ready' && code === '503')) continue; // Readiness body
        const name = response.$ref?.split('/').pop();
        const target = name ? engine.components.responses[name] : response;
        expect(target.content['application/json'].schema.$ref, `${o.key} ${code}`).toBe(
          '../schemas/v1/errors.schema.json#/$defs/HttpError',
        );
      }
    }
  });

  it('accepts Idempotency-Key on mutating POSTs', () => {
    for (const key of ['POST /v1/pdf/preparations', 'POST /v1/pdf/preparations/{preparation_id}/complete', 'POST /v1/pdf/validations']) {
      const o = operations(engine).find((x) => x.key === key);
      expect(paramNames(engine, o), key).toContain('Idempotency-Key');
    }
  });
});

describe('Hub Authorization Foundation OpenAPI (ADR-0013)', () => {
  it('exposes exactly the P1.5 endpoints and the two of ADR-0023', () => {
    expect(operations(hub).map((o) => o.key).sort()).toEqual(
      [
        'GET /.well-known/jwks.json',
        'GET /api/v1/instance',
        'POST /api/v1/local/authorizations',
        'POST /api/v1/local/authorizations/consume',
        'POST /api/v1/local/authorizations/{authorization_id}/revoke',
        'POST /api/v1/local/attempts/{attempt_id}/signature',
        'POST /api/v1/local/signing-requests/{signing_request_id}/attempts',
      ].sort(),
    );
  });

  it('requires an authenticated session with CSRF on every page operation', () => {
    for (const key of [
      'POST /api/v1/local/authorizations',
      'POST /api/v1/local/authorizations/{authorization_id}/revoke',
      'POST /api/v1/local/signing-requests/{signing_request_id}/attempts',
      'POST /api/v1/local/attempts/{attempt_id}/signature',
    ]) {
      const o = operations(hub).find((x) => x.key === key);
      expect(o.op.security, key).toEqual([{ sessionCookie: [], csrfHeader: [] }]);
    }
  });

  it('authenticates consume only by the JWS and never makes it idempotent', () => {
    const o = operations(hub).find((x) => x.key === 'POST /api/v1/local/authorizations/consume');
    expect(o.op.security).toEqual([]);
    expect(paramNames(hub, o)).not.toContain('Idempotency-Key');
    expect(Object.keys(o.op.responses)).toEqual(expect.arrayContaining(['200', '401', '409', '410']));
    expect(Object.keys(o.op.responses)).not.toContain('403');
  });

  it('serves JWKS and instance metadata without authentication', () => {
    for (const key of ['GET /.well-known/jwks.json', 'GET /api/v1/instance']) {
      expect(operations(hub).find((x) => x.key === key).op.security, key).toEqual([]);
    }
  });
});

describe('Hub contract harmonization (C-01..C-09)', () => {
  const registry = readJson(join(ROOT, 'errors/registry.json')).errors;
  const byCode = new Map(registry.map((e) => [e.code, e]));
  const response = (r) => (r.$ref ? hub.components.responses[r.$ref.split('/').pop()] : r);
  const codesIn = (text) => [...new Set(text.match(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b|\bREPLAY\b|\bCONFLICT\b|\bFORBIDDEN\b|\bUNAUTHENTICATED\b/g) ?? [])];
  const find = (key) => operations(hub).find((x) => x.key === key);

  it('declares exactly the responses each operation can produce', () => {
    const expected = {
      'GET /.well-known/jwks.json': ['200', '304', '404', '422', '429', '500', '503'],
      'GET /api/v1/instance': ['200', '404', '422', '429', '500', '503'],
      'POST /api/v1/local/authorizations': ['201', '401', '403', '404', '409', '410', '413', '422', '429', '500', '503'],
      'POST /api/v1/local/authorizations/consume': ['200', '401', '409', '410', '413', '422', '429', '500', '503'],
      'POST /api/v1/local/authorizations/{authorization_id}/revoke': ['200', '401', '403', '404', '409', '413', '422', '429', '500', '503'],
      'POST /api/v1/local/signing-requests/{signing_request_id}/attempts': ['201', '401', '403', '404', '409', '413', '422', '429', '500', '503'],
      'POST /api/v1/local/attempts/{attempt_id}/signature': ['200', '401', '403', '404', '409', '413', '422', '429', '500', '503'],
    };
    for (const o of operations(hub)) expect(Object.keys(o.op.responses).sort(), o.key).toEqual([...expected[o.key]].sort());
  });

  it('associates every declared error status only with Hub registry codes of that status', () => {
    for (const o of operations(hub)) {
      for (const [status, r] of Object.entries(o.op.responses)) {
        if (!/^[45]/.test(status)) continue;
        const target = response(r);
        expect(target.content['application/json'].schema.$ref, `${o.key} ${status}`).toBe('../schemas/v1/errors.schema.json#/$defs/HttpError');
        const codes = codesIn(target.description);
        expect(codes.length, `${o.key} ${status}`).toBeGreaterThan(0);
        for (const code of codes) {
          const entry = byCode.get(code);
          expect(entry, `${o.key} ${status} ${code}`).toBeDefined();
          expect(entry.surfaces, `${o.key} ${status} ${code}`).toContain('hub');
          expect(String(entry.http_status), `${o.key} ${status} ${code}`).toBe(status);
        }
      }
    }
  });

  it('declares the consume codes of the approved classification (C-06) and no ORIGIN_DENIED anywhere (C-05)', () => {
    const consume = find('POST /api/v1/local/authorizations/consume');
    expect(codesIn(response(consume.op.responses['409']).description).sort()).toEqual(['ATTEMPT_NOT_ACTIVE', 'AUTHORIZATION_REVOKED', 'REPLAY']);
    expect(codesIn(response(consume.op.responses['401']).description)).toEqual(['AUTHORIZATION_INVALID']);
    expect(codesIn(response(consume.op.responses['410']).description)).toEqual(['AUTHORIZATION_EXPIRED']);
    expect(consume.op.responses['403']).toBeUndefined();
    for (const o of operations(hub)) {
      for (const r of Object.values(o.op.responses)) expect(response(r).description, o.key).not.toContain('ORIGIN_DENIED');
    }
    const origin = byCode.get('ORIGIN_DENIED');
    // Native and page bridge only (P3-D2 added the bridge surface): never an HTTP code.
    expect(origin.surfaces).toEqual(['native', 'bridge']);
    expect(origin.http_status).toBeNull();
    expect(byCode.get('ATTEMPT_NOT_ACTIVE').description).toBe('Signing attempt, or its request, consent or preparation, is no longer usable.');
  });

  it('documents the consume host rules: retryable false, one request, positive outcome and native mapping (C-04)', () => {
    const d = find('POST /api/v1/local/authorizations/consume').op.description;
    for (const phrase of ['retryable: false', 'exactly one consume request', 'never repeats it automatically', 'monotonic consume deadline', 'returned\n          metadata', 'AUTHORIZATION_CONSUME_FAILED', 'Definitive refusal', 'Ambiguous']) {
      expect(d.replace(/\s+/g, ' '), phrase).toContain(phrase.replace(/\\n\s*/g, ' ').replace(/\s+/g, ' '));
    }
    for (const [status, r] of Object.entries(find('POST /api/v1/local/authorizations/consume').op.responses)) {
      if (/^[45]/.test(status)) expect(response(r).description, status).toMatch(/retryable false/);
    }
  });

  it('declares Retry-After on every RATE_LIMITED response (C-09)', () => {
    for (const o of operations(hub)) {
      const r = response(o.op.responses['429']);
      expect(r.headers?.['Retry-After'], o.key).toEqual({ $ref: '#/components/headers/RetryAfter' });
    }
    expect(hub.components.headers.RetryAfter.schema).toEqual({ type: 'integer', minimum: 1 });
  });

  it('accepts X-Correlation-Id on every operation, refusing malformed values with 422 (C-02)', () => {
    for (const o of operations(hub)) {
      expect(paramNames(hub, o), o.key).toContain('X-Correlation-Id');
      expect(o.op.responses['422'], o.key).toBeDefined();
    }
    expect(hub.components.parameters.CorrelationId.description).toMatch(/never replaced/);
  });

  it('serves JWKS with ETag and 304, never an empty success (C-01)', () => {
    const jwks = find('GET /.well-known/jwks.json');
    expect(paramNames(hub, jwks)).toContain('If-None-Match');
    expect(jwks.op.responses['200'].headers.ETag).toBeDefined();
    expect(jwks.op.responses['304'].content).toBeUndefined();
    expect(jwks.op.description).toMatch(/never an empty key set/);
    const schema = readJson(join(ROOT, 'schemas/v1/authorization/jwks.schema.json'));
    expect(schema.properties.keys.minItems).toBe(1);
  });

  it('states the session and CSRF error mapping, never 419 or a redirect (C-03)', () => {
    expect(hub.components.securitySchemes.sessionCookie.description).toMatch(/401 UNAUTHENTICATED, never a redirect/);
    expect(hub.components.securitySchemes.csrfHeader.description).toMatch(/403 FORBIDDEN, never 419/);
  });

  it('describes issuance on a prepared (not completed) preparation and the idempotent retry rules (C-07, C-08)', () => {
    const issue = find('POST /api/v1/local/authorizations').op.description.replace(/\s+/g, ' ');
    expect(issue).toContain('in status `prepared`');
    expect(issue).not.toMatch(/completed Engine preparation/);
    for (const phrase of ['byte-identical body', 'fresh Engine observation', 'IDEMPOTENCY_CONFLICT', 'never yields a usable replay success']) expect(issue).toContain(phrase);
    expect(find('POST /api/v1/local/authorizations/{authorization_id}/revoke').op.description).toMatch(/`status: expired` and no state change/);
  });
});

describe('contract versions', () => {
  it('uses the harmonized draft versions and keeps the API namespaces', () => {
    expect(readJson(join(ROOT, 'package.json')).version).toBe('0.1.0-draft.3');
    expect(engine.info.version).toBe('1.0.0-draft.2');
    expect(hub.info.version).toBe('1.0.0-draft.3');
    for (const o of operations(engine)) if (!o.path.startsWith('/health/')) expect(o.path, o.key).toMatch(/^\/v1\//);
    for (const o of operations(hub)) if (o.path.startsWith('/api/')) expect(o.path, o.key).toMatch(/^\/api\/v1\//);
  });
});

describe('OpenAPI documents', () => {
  for (const [name, doc] of [['engine.v1.yaml', engine], ['hub-authorization.v1.yaml', hub]]) {
    it(`${name}: every external $ref resolves to a compiled schema`, () => {
      const refs = externalRefs(doc);
      expect(refs.length).toBeGreaterThan(0);
      for (const ref of refs) {
        const [file, fragment] = ref.split('#');
        expect(file.startsWith('../schemas/v1/'), ref).toBe(true);
        const id = ID_BASE + file.replace('../', '') + (fragment ? `#${fragment}` : '');
        expect(ajv().getSchema(id), ref).toBeTypeOf('function');
      }
    });

    it(`${name}: every operation has an operationId and documented error responses`, () => {
      for (const o of operations(doc)) {
        expect(o.op.operationId, o.key).toMatch(/^[a-z][A-Za-z]+$/);
        expect(Object.keys(o.op.responses).some((c) => /^[45]/.test(c)), o.key).toBe(true);
      }
    });
  }
});
