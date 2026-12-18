// SPDX-License-Identifier: Apache-2.0
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ROOT, readJson } from './support/schemas.mjs';

const registry = readJson(join(ROOT, 'errors/registry.json')).errors;
const schema = readJson(join(ROOT, 'schemas/v1/errors.schema.json')).$defs;
const bridge = readJson(join(ROOT, 'schemas/v1/bridge/response.schema.json')).$defs;
const sorted = (a) => [...a].sort();

describe('error taxonomy', () => {
  it('has unique UPPER_SNAKE_CASE codes', () => {
    const codes = registry.map((e) => e.code);
    expect(new Set(codes).size).toBe(codes.length);
    for (const c of codes) expect(c).toMatch(/^[A-Z][A-Z0-9_]*$/);
  });

  it('schema enums mirror the registry', () => {
    expect(sorted(schema.ErrorCode.enum)).toEqual(sorted(registry.map((e) => e.code)));
    expect(sorted(schema.NativeErrorCode.enum)).toEqual(
      sorted(registry.filter((e) => e.surfaces.includes('native')).map((e) => e.code)),
    );
    expect(sorted(schema.HttpErrorCode.enum)).toEqual(
      sorted(
        registry
          .filter((e) => e.http_status !== null && (e.surfaces.includes('hub') || e.surfaces.includes('engine')))
          .map((e) => e.code),
      ),
    );
  });

  it('bridge codes mirror the registry and add only extension-local refusals to the native codes', () => {
    const bridgeCodes = registry.filter((e) => e.surfaces.includes('bridge')).map((e) => e.code);
    expect(sorted(bridge.BridgeErrorCode.enum)).toEqual(sorted(bridgeCodes));
    // An SDK reports a missing extension; no envelope carries it.
    expect(bridgeCodes).not.toContain('EXTENSION_MISSING');
    expect(bridgeCodes.filter((c) => !schema.NativeErrorCode.enum.includes(c))).toEqual(['RATE_LIMITED']);
    for (const e of registry.filter((x) => x.surfaces.includes('bridge'))) expect(e.origins.length, e.code).toBeGreaterThan(0);
    const limit = registry.find((e) => e.code === 'RATE_LIMITED');
    expect(limit.origins).toEqual(['extension']);
    // Nothing reached the host: the identical request may be sent again later (never automatically).
    expect(limit.retryable).toBe(true);
  });

  it('keeps the protocol 1 native code list unchanged (protocol 2 adds no code)', () => {
    expect(sorted(schema.NativeErrorCode.enum)).toEqual(sorted([
      'EXTENSION_MISSING', 'HOST_MISSING', 'VERSION_UNSUPPORTED', 'ORIGIN_DENIED', 'INSTANCE_UNTRUSTED',
      'INVALID_MESSAGE', 'AUTHORIZATION_INVALID', 'AUTHORIZATION_EXPIRED', 'AUTHORIZATION_REVOKED', 'REPLAY',
      'AUTHORIZATION_CONSUME_FAILED', 'CONSENT_DECLINED', 'CERT_NOT_FOUND', 'TOKEN_REMOVED', 'PIN_CANCELLED',
      'PIN_BLOCKED', 'DRIVER_UNAVAILABLE', 'UNSUPPORTED_ALGORITHM', 'NATIVE_DISCONNECTED', 'TIMEOUT', 'INTERNAL_ERROR',
    ]));
  });

  it('includes every Native Messaging error listed in SPEC §8.4', () => {
    const spec = [
      'EXTENSION_MISSING', 'HOST_MISSING', 'VERSION_UNSUPPORTED', 'ORIGIN_DENIED', 'INVALID_MESSAGE',
      'AUTHORIZATION_INVALID', 'AUTHORIZATION_EXPIRED', 'REPLAY', 'CERT_NOT_FOUND', 'TOKEN_REMOVED',
      'PIN_CANCELLED', 'PIN_BLOCKED', 'DRIVER_UNAVAILABLE', 'UNSUPPORTED_ALGORITHM', 'NATIVE_DISCONNECTED', 'TIMEOUT',
    ];
    expect(spec.filter((c) => !schema.NativeErrorCode.enum.includes(c))).toEqual([]);
  });

  it('declares consistent surfaces, origins and HTTP statuses', () => {
    for (const e of registry) {
      expect(e.surfaces.length, e.code).toBeGreaterThan(0);
      const http = e.surfaces.includes('hub') || e.surfaces.includes('engine');
      if (http) expect(e.http_status, e.code).toBeGreaterThanOrEqual(400);
      else expect(e.http_status, e.code).toBeNull();
      if (e.surfaces.includes('native') || e.surfaces.includes('bridge')) expect(e.origins.length, e.code).toBeGreaterThan(0);
      for (const s of e.surfaces) expect(['native', 'bridge', 'hub', 'engine']).toContain(s);
      for (const o of e.origins) expect(['sdk', 'extension', 'host']).toContain(o);
      expect(e.description.length, e.code).toBeGreaterThan(10);
    }
  });

  it('never marks ambiguous signing outcomes or PIN failures as retryable', () => {
    const mustNotRetry = [
      'TIMEOUT', 'NATIVE_DISCONNECTED', 'AUTHORIZATION_CONSUME_FAILED', 'REPLAY',
      'PIN_CANCELLED', 'PIN_BLOCKED', 'TOKEN_REMOVED', 'CONSENT_DECLINED',
    ];
    for (const code of mustNotRetry) expect(registry.find((e) => e.code === code).retryable, code).toBe(false);
  });
});
