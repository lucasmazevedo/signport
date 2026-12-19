// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import { ROOT, readJson, validatorFor } from './support/schemas.mjs';

const pub = parse(readFileSync(join(ROOT, 'openapi', 'hub-public.v1.yaml'), 'utf8'));
const registry = new Map(readJson(join(ROOT, 'errors/registry.json')).errors.map((e) => [e.code, e]));
const METHODS = ['get', 'post', 'put', 'patch', 'delete'];
const ops = Object.entries(pub.paths).flatMap(([path, item]) =>
  METHODS.filter((m) => item[m]).map((m) => ({ key: `${m.toUpperCase()} ${path}`, path, method: m, item, op: item[m] })),
);
const find = (key) => ops.find((o) => o.key === key);
const response = (r) => (r.$ref ? pub.components.responses[r.$ref.split('/').pop()] : r);
const paramNames = (o) =>
  [...(o.item.parameters ?? []), ...(o.op.parameters ?? [])].map((p) => (p.$ref ? pub.components.parameters[p.$ref.split('/').pop()].name : p.name));
const codesIn = (text) => [...new Set(text.match(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b|\bCONFLICT\b|\bFORBIDDEN\b|\bUNAUTHENTICATED\b/g) ?? [])];

describe('Hub public API contract (MVP-3)', () => {
  it('is OpenAPI 3.1, Apache-2.0, bearer-only', () => {
    expect(pub.openapi).toBe('3.1.0');
    expect(pub.info.license.identifier).toBe('Apache-2.0');
    expect(Object.keys(pub.components.securitySchemes)).toEqual(['applicationCredential']);
    expect(pub.components.securitySchemes.applicationCredential).toMatchObject({ type: 'http', scheme: 'bearer' });
    expect(pub.security).toEqual([{ applicationCredential: [] }]);
    // No cookie, no CSRF header, no session scheme of the App is ever a way into this API.
    expect(JSON.stringify(pub)).not.toMatch(/sessionCookie|csrfHeader|X-XSRF-TOKEN/);
  });

  it('exposes exactly the milestone 3 operations, every one under /api/v1', () => {
    expect(ops.map((o) => o.key).sort()).toEqual(
      [
        'GET /api/v1/application',
        'POST /api/v1/documents',
        'GET /api/v1/documents/{document_id}',
        'POST /api/v1/documents/{document_id}/versions',
        'POST /api/v1/signing-requests',
        'GET /api/v1/signing-requests/{request_id}',
        'POST /api/v1/signing-requests/{request_id}/cancel',
        'POST /api/v1/signing-requests/{request_id}/signing-url',
      ].sort(),
    );
  });

  it('states for each operation whether it is implemented or planned, and which single scope it needs', () => {
    const expected = {
      'GET /api/v1/application': ['implemented', null],
      'POST /api/v1/documents': ['planned-part-b', 'documents:write'],
      'GET /api/v1/documents/{document_id}': ['planned-part-b', 'documents:read'],
      'POST /api/v1/documents/{document_id}/versions': ['planned-part-b', 'documents:write'],
      'POST /api/v1/signing-requests': ['planned-part-b', 'requests:write'],
      'GET /api/v1/signing-requests/{request_id}': ['planned-part-b', 'requests:read'],
      'POST /api/v1/signing-requests/{request_id}/cancel': ['planned-part-b', 'requests:write'],
      'POST /api/v1/signing-requests/{request_id}/signing-url': ['planned-part-b', 'requests:write'],
    };
    const scopes = readJson(join(ROOT, 'schemas/v1/hub/public-api.schema.json')).$defs.Scope.enum;
    for (const o of ops) {
      expect([o.op['x-signport-availability'], o.op['x-signport-scope']], o.key).toEqual(expected[o.key]);
      if (o.op['x-signport-scope'] !== null) expect(scopes, o.key).toContain(o.op['x-signport-scope']);
    }
    // Every scope of the schema is used by a route, and none of them can consent or sign.
    expect([...new Set(ops.map((o) => o.op['x-signport-scope']).filter(Boolean))].sort()).toEqual([...scopes].sort());
    expect(scopes.join(' ')).not.toMatch(/consent|sign\b|authorization|engine|certificate|result/);
  });

  it('declares exactly the responses each operation can produce, all errors as HttpError', () => {
    const common = ['401', '404', '422', '429', '500', '503'];
    const expected = {
      'GET /api/v1/application': ['200', ...common],
      'POST /api/v1/documents': ['200', '201', ...common, '403', '409', '413'],
      'GET /api/v1/documents/{document_id}': ['200', ...common, '403'],
      'POST /api/v1/documents/{document_id}/versions': ['200', '201', ...common, '403', '409', '413'],
      'POST /api/v1/signing-requests': ['200', '201', ...common, '403', '409', '413'],
      'GET /api/v1/signing-requests/{request_id}': ['200', ...common, '403'],
      'POST /api/v1/signing-requests/{request_id}/cancel': ['200', ...common, '403', '409'],
      'POST /api/v1/signing-requests/{request_id}/signing-url': ['201', ...common, '403', '409'],
    };
    for (const o of ops) {
      expect(Object.keys(o.op.responses).sort(), o.key).toEqual([...expected[o.key]].sort());
      for (const [status, r] of Object.entries(o.op.responses)) {
        if (!/^[45]/.test(status)) continue;
        expect(response(r).content['application/json'].schema.$ref, `${o.key} ${status}`).toBe('../schemas/v1/errors.schema.json#/$defs/HttpError');
      }
    }
  });

  it('associates each error status only with Hub registry codes of that status', () => {
    for (const o of ops) {
      for (const [status, r] of Object.entries(o.op.responses)) {
        if (!/^[45]/.test(status)) continue;
        const codes = codesIn(response(r).description);
        expect(codes.length, `${o.key} ${status}`).toBeGreaterThan(0);
        for (const code of codes) {
          const entry = registry.get(code);
          expect(entry, `${o.key} ${status} ${code}`).toBeDefined();
          expect(entry.surfaces, `${o.key} ${status} ${code}`).toContain('hub');
          expect(String(entry.http_status), `${o.key} ${status} ${code}`).toBe(status);
        }
      }
    }
  });

  it('requires a scope check (403) on every operation that has a scope, and none where it has none', () => {
    for (const o of ops) expect('403' in o.op.responses, o.key).toBe(o.op['x-signport-scope'] !== null);
  });

  it('requires Idempotency-Key on every creation of a resource, and only there', () => {
    const creations = [
      'POST /api/v1/documents',
      'POST /api/v1/documents/{document_id}/versions',
      'POST /api/v1/signing-requests',
    ];
    for (const o of ops) {
      const names = paramNames(o);
      expect(names.includes('Idempotency-Key'), o.key).toBe(creations.includes(o.key));
    }
    const key = pub.components.parameters.IdempotencyKeyRequired;
    expect(key.required).toBe(true);
    expect(key.schema).toMatchObject({ minLength: 16, maxLength: 128, pattern: '^[A-Za-z0-9_-]+$' });
    for (const k of creations) expect(find(k).op.responses['409'], k).toBeDefined();
  });

  it('accepts X-Correlation-Id everywhere, declares Retry-After on 429 and WWW-Authenticate on 401', () => {
    for (const o of ops) {
      expect(paramNames(o), o.key).toContain('X-Correlation-Id');
      expect(response(o.op.responses['429']).headers['Retry-After'], o.key).toEqual({ $ref: '#/components/headers/RetryAfter' });
      expect(response(o.op.responses['401']).headers['WWW-Authenticate'], o.key).toBeDefined();
    }
    expect(pub.components.headers.RetryAfter.schema).toEqual({ type: 'integer', minimum: 1 });
  });

  it('never answers a success body that could hold a secret without no-store', () => {
    for (const o of ops) {
      for (const [status, r] of Object.entries(o.op.responses)) {
        if (status === '201' || (status === '200' && o.method === 'get')) {
          expect(r.headers?.['Cache-Control'], `${o.key} ${status}`).toEqual({ $ref: '#/components/headers/NoStore' });
        }
      }
    }
  });

  it('keeps the application, never the tenant or the signer, out of every request body', () => {
    const schema = readJson(join(ROOT, 'schemas/v1/hub/public-api.schema.json'));
    const body = schema.$defs.CreateSigningRequest;
    expect(body.additionalProperties).toBe(false);
    for (const field of ['tenant_id', 'application_id', 'signer_membership_id', 'user_id', 'status']) {
      expect(Object.keys(body.properties), field).not.toContain(field);
    }
    for (const name of ['SigningRequest', 'Document', 'DocumentVersion', 'SigningUrl', 'CurrentApplication']) {
      const names = [];
      const visit = (node) => {
        if (node && typeof node === 'object') {
          if (node.properties) names.push(...Object.keys(node.properties));
          Object.values(node).forEach(visit);
        }
      };
      visit(schema.$defs[name]);
      for (const forbidden of ['signer_email', 'invitation_token', 'token', 'secret', 'secret_hash', 'password', 'file_name']) {
        expect(names, `${name} ${forbidden}`).not.toContain(forbidden);
      }
    }
  });

  it('resolves every external $ref to a compiled schema', () => {
    const refs = [];
    const visit = (node) => {
      if (node && typeof node === 'object') {
        for (const [k, v] of Object.entries(node)) {
          if (k === '$ref' && typeof v === 'string' && !v.startsWith('#')) refs.push(v);
          else visit(v);
        }
      }
    };
    visit(pub);
    expect(refs.length).toBeGreaterThan(10);
    for (const ref of new Set(refs)) {
      const [file, fragment] = ref.split('#');
      const id = `https://signport.invalid/schemas/v1/${file.replace('../schemas/v1/', '')}`;
      expect(validatorFor(fragment ? `${id}#${fragment}` : id), ref).toBeTypeOf('function');
    }
  });

  it('keeps the examples free of anything that looks like a working credential', () => {
    const text = readFileSync(join(ROOT, 'openapi', 'hub-public.v1.yaml'), 'utf8');
    expect(text).not.toMatch(/sp_sandbox_[a-z0-9]{16}_[A-Za-z0-9_-]{43}/);
  });
});
