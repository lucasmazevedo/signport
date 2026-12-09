// SPDX-License-Identifier: Apache-2.0
// Portable-pattern compatibility lint (RS-06, A0S-REV-03 (10)). Every `pattern`
// in the canonical schemas and OpenAPI documents must stay inside a subset that
// ECMA-262 (AJV), PCRE (PHP validators such as Opis) and Python `re` (the
// Engine) interpret identically, so one canonical schema set serves every
// validator without runtime translation. The subset and the remaining dialect
// differences are documented in the package README ("Portable patterns").
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import { ROOT, readJson, rel, schemaFiles, validatorFor } from './support/schemas.mjs';

const S = 'https://signport.invalid/schemas/v1/';
const SAFE_ESCAPES = new Set(['\\', '/', '.', '-', '[', ']', '(', ')', '{', '}', '*', '+', '?', '|', '^', '$']);
const SPECIAL = new Set(['\\', '^', '$', '.', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}']);

/** Returns a list of violations of the portable subset (empty when portable). */
export function portabilityViolations(pattern) {
  const v = [];
  if (!pattern.startsWith('^') || !pattern.endsWith('$') || pattern.endsWith('\\$')) v.push('must be anchored with ^...$');
  if (/[^\x20-\x7e]/.test(pattern)) v.push('non-ASCII or control character in the pattern');
  let i = pattern.startsWith('^') ? 1 : 0;
  const end = pattern.endsWith('$') && !pattern.endsWith('\\$') ? pattern.length - 1 : pattern.length;
  let depth = 0;
  let canQuantify = false;
  const escape = (inClass) => {
    const c = pattern[i + 1];
    if (c === 'x' && /^[0-9A-Fa-f]{2}$/.test(pattern.slice(i + 2, i + 4))) {
      i += 4;
      return;
    }
    if (c !== undefined && SAFE_ESCAPES.has(c)) {
      i += 2;
      return;
    }
    v.push(`escape \\${c ?? ''} is not portable${inClass ? ' (in a class)' : ''}`);
    i += 2;
  };
  while (i < end) {
    const c = pattern[i];
    if (c === '\\') {
      escape(false);
      canQuantify = true;
    } else if (c === '[') {
      i++;
      if (pattern[i] === '^') i++;
      let first = true;
      while (i < end && (pattern[i] !== ']' || first)) {
        if (pattern[i] === '\\') escape(true);
        else if (pattern[i] === '[') {
          v.push('unescaped [ inside a class');
          i++;
        } else i++;
        first = false;
      }
      if (pattern[i] !== ']') v.push('unterminated class');
      i++;
      canQuantify = true;
    } else if (c === '(') {
      if (pattern.slice(i, i + 3) !== '(?:') v.push('only non-capturing groups (?:...) are portable');
      i += pattern.slice(i, i + 3) === '(?:' ? 3 : 1;
      depth++;
      canQuantify = false;
    } else if (c === ')') {
      depth--;
      i++;
      canQuantify = true;
    } else if (c === '|') {
      i++;
      canQuantify = false;
    } else if (c === '*' || c === '+' || c === '?' || c === '{') {
      if (!canQuantify) v.push(`quantifier ${c} without an atom`);
      if (c === '{') {
        const m = /^\{[0-9]+(?:,[0-9]*)?\}/.exec(pattern.slice(i));
        if (!m) v.push('malformed {n,m} quantifier');
        i += m ? m[0].length : 1;
      } else i++;
      if (pattern[i] === '?' || pattern[i] === '+') v.push('lazy or possessive quantifiers are not portable');
      canQuantify = false;
    } else if (c === '.') {
      v.push('. differs between dialects (line terminators); use an explicit class');
      i++;
    } else if (c === '^' || c === '$') {
      v.push(`${c} is only allowed as the outer anchor`);
      i++;
    } else {
      if (SPECIAL.has(c)) v.push(`unescaped ${c}`);
      i++;
      canQuantify = true;
    }
  }
  if (depth !== 0) v.push('unbalanced groups');
  return v;
}

function collectPatterns() {
  const out = [];
  const visit = (node, where) => {
    if (!node || typeof node !== 'object') return;
    for (const [k, val] of Object.entries(node)) {
      if (k === 'pattern' && typeof val === 'string') out.push({ where: `${where}/pattern`, pattern: val });
      else if (k === 'patternProperties') out.push({ where: `${where}/patternProperties`, pattern: null });
      else visit(val, `${where}/${k}`);
    }
  };
  for (const f of schemaFiles()) visit(readJson(f), rel(f));
  for (const name of ['engine.v1.yaml', 'hub-authorization.v1.yaml']) {
    visit(parse(readFileSync(join(ROOT, 'openapi', name), 'utf8')), `openapi/${name}`);
  }
  return out;
}

describe('portable-pattern lint (whole catalogue)', () => {
  const patterns = collectPatterns();

  it('finds the schema and OpenAPI patterns, and no patternProperties', () => {
    expect(patterns.length).toBeGreaterThanOrEqual(20);
    expect(patterns.filter((p) => p.pattern === null)).toEqual([]);
  });

  it.each(patterns.map((p) => [p.where, p.pattern]))('%s is in the portable subset', (_w, pattern) => {
    expect(portabilityViolations(pattern)).toEqual([]);
    expect(() => new RegExp(pattern, 'u')).not.toThrow();
    expect(() => new RegExp(pattern)).not.toThrow();
  });

  it.each([
    ['\\u escape (unsupported by PCRE)', '^[^\\u0000-\\u001F]*$'],
    ['\\s shorthand (Unicode-dependent)', '^https://[^\\s@]+$'],
    ['\\d shorthand (Unicode digits in Python)', '^\\d+$'],
    ['\\w shorthand', '^\\w+$'],
    ['dot', '^a.b$'],
    ['lookahead', '^(?!0000)[0-9]{4}$'],
    ['capturing group', '^(a|b)$'],
    ['lazy quantifier', '^a+?$'],
    ['unanchored', '[a-z]+'],
    ['inner anchor', '^a$|^b$'],
    ['backreference', '^(?:a)\\1$'],
    ['Unicode property escape', '^\\p{L}+$'],
  ])('rejects %s', (_n, pattern) => {
    expect(portabilityViolations(pattern)).not.toEqual([]);
  });
});

describe('RS-06 control-character pattern: equivalence with the original', () => {
  const ORIGINAL = /^[^\u0000-\u001F\u007F]*$/u; // P0 pattern (ECMA-262 only)
  const PORTABLE_SOURCE = '^[^\\x00-\\x1F\\x7F]*$';
  const PORTABLE = new RegExp(PORTABLE_SOURCE, 'u');
  const common = readJson(join(ROOT, 'schemas/v1/common.schema.json')).$defs;
  const display = validatorFor(`${S}common.schema.json#/$defs/DisplayText`);
  const short = validatorFor(`${S}common.schema.json#/$defs/ShortText`);
  const chars = [];
  for (let cp = 0; cp <= 0xffff; cp++) chars.push(String.fromCharCode(cp));
  for (const cp of [0x10000, 0x1f4c4, 0x1f600, 0x10ffff]) chars.push(String.fromCodePoint(cp));

  it('both definitions carry exactly the approved portable pattern', () => {
    expect(common.DisplayText.pattern).toBe(PORTABLE_SOURCE);
    expect(common.ShortText.pattern).toBe(PORTABLE_SOURCE);
    expect(JSON.stringify(common.DisplayText.pattern)).toBe('"^[^\\\\x00-\\\\x1F\\\\x7F]*$"');
  });

  it('matches exactly the same strings as the original for every BMP code unit and sample supplementary characters, alone, embedded and trailing', () => {
    const differences = [];
    for (const ch of chars) {
      for (const s of [ch, `a${ch}b`, `abc${ch}`, `${ch}abc`]) if (ORIGINAL.test(s) !== PORTABLE.test(s)) differences.push(s);
    }
    expect(differences).toEqual([]);
  });

  it('rejects exactly U+0000-U+001F and U+007F among single code units', () => {
    const rejected = chars.filter((ch) => !PORTABLE.test(ch)).map((ch) => ch.codePointAt(0));
    expect(rejected).toEqual([...Array.from({ length: 0x20 }, (_, k) => k), 0x7f]);
  });

  it.each([
    ['empty string (pattern matches; minLength rejects)', '', true, false],
    ['ordinary ASCII', 'Laudo 001', true, true],
    ['trailing LF', 'abc\n', false, false],
    ['trailing CR', 'abc\r', false, false],
    ['trailing CRLF', 'abc\r\n', false, false],
    ['LF only', '\n', false, false],
    ['embedded DEL', 'a\u007fb', false, false],
    ['C1 control U+0085 (allowed, as before)', 'a\u0085b', true, true],
    ['line separator U+2028 (allowed, as before)', 'a b', true, true],
    ['supplementary character', 'Contrato \u{1F4C4}', true, true],
  ])('%s', (_n, text, patternMatches, schemaValid) => {
    expect(PORTABLE.test(text)).toBe(patternMatches);
    expect(ORIGINAL.test(text)).toBe(patternMatches);
    expect(display(text)).toBe(schemaValid);
    expect(short(text)).toBe(schemaValid);
  });

  it('counts length in code points for supplementary characters (JSON Schema)', () => {
    expect(display('\u{1F600}'.repeat(500))).toBe(true);
    expect(display('\u{1F600}'.repeat(501))).toBe(false);
    expect(short('\u{1F600}'.repeat(200))).toBe(true);
    expect(short('\u{1F600}'.repeat(201))).toBe(false);
  });

  it('ECMA-262 $ is the end of input: a trailing newline never matches (PCRE and Python need end-of-input anchoring, see README)', () => {
    for (const { pattern } of collectPatterns()) {
      const re = new RegExp(pattern, 'u');
      expect(re.test('\n'), pattern).toBe(false);
    }
  });
});
