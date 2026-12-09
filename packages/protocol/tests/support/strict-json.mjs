// SPDX-License-Identifier: Apache-2.0
// Strict RFC 8259 parser for SignPort authorization JSON (JWS header and claims).
// Test-support reference (executable specification); production components
// implement the same profile with their own parser. Rules:
// - duplicate object member names are rejected after unescaping (I-JSON,
//   RFC 7493 §2.3);
// - strings and member names must be well-formed Unicode: an unpaired or
//   misordered surrogate escape is rejected (RFC 7493 §2.1, RS-02); malformed
//   UTF-8 bytes are rejected by the byte decoder (decodeUtf8Strict);
// - a leading U+FEFF (UTF-8 BOM) is rejected, never stripped (RS-03);
// - a number that is not finite after conversion (e.g. 1e400) is rejected
//   (RS-04); with `integerProfile`, every number must also be a plain integer
//   literal (no fraction, no exponent) whose value is a safe integer, so a value
//   never becomes valid through rounding (RS-04, authorization profile);
// - container nesting is bounded (RS-05). Depth convention: a top-level array or
//   object has depth 1; a container directly inside a container of depth d has
//   depth d + 1; scalars add no depth. Depth `maxDepth` is accepted, depth
//   `maxDepth + 1` is rejected before it is parsed (so recursion is bounded);
// - `maxBytes`, when given, bounds the UTF-8 length of the input before parsing.
// The parser is used only by the reference authorization verifier and its tests;
// these limits do not apply to Engine or Native Messaging payloads.

const WS = /[ \t\n\r]*/y;
const STRING = /"(?:[^"\\\u0000-\u001F]|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*"/y;
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const PLAIN_INTEGER = /^-?(?:0|[1-9][0-9]*)$/;

export const DEFAULT_MAX_DEPTH = 64;

export class StrictJsonError extends Error {}

/** Decodes UTF-8 bytes without stripping a BOM and rejecting malformed sequences. */
export function decodeUtf8Strict(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new StrictJsonError('malformed UTF-8');
  }
}

/**
 * @param {string} text
 * @param {{maxDepth?: number, maxBytes?: number, integerProfile?: boolean}} [options]
 */
export function parseStrictJson(text, options = {}) {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const integerProfile = options.integerProfile === true;
  let i = 0;
  const fail = (msg) => {
    throw new StrictJsonError(`${msg} at offset ${i}`);
  };
  if (typeof text !== 'string') fail('input is not a string');
  if (options.maxBytes !== undefined && Buffer.byteLength(text, 'utf8') > options.maxBytes) fail('input too large');
  if (text.charCodeAt(0) === 0xfeff) fail('byte order mark');
  if (!text.isWellFormed()) fail('ill-formed Unicode');
  const ws = () => {
    WS.lastIndex = i;
    WS.exec(text);
    i = WS.lastIndex;
  };
  const match = (re) => {
    re.lastIndex = i;
    const m = re.exec(text);
    if (!m) return null;
    i = re.lastIndex;
    return m[0];
  };
  const string = (what) => {
    const value = JSON.parse(match(STRING) ?? fail(`expected ${what}`));
    if (!value.isWellFormed()) fail(`unpaired surrogate in ${what}`);
    return value;
  };
  const number = (lexeme) => {
    const value = Number(lexeme);
    if (!Number.isFinite(value)) fail('number is not finite');
    if (integerProfile && !(PLAIN_INTEGER.test(lexeme) && Number.isSafeInteger(value))) fail('number is not a plain safe integer');
    return value;
  };
  // `depth` is the depth of the enclosing container (0 at top level).
  const value = (depth) => {
    ws();
    const ch = text[i];
    if (ch === '{' || ch === '[') {
      if (depth + 1 > maxDepth) fail('nesting too deep');
      i++;
      return ch === '{' ? object(depth + 1) : array(depth + 1);
    }
    if (ch === '"') return string('string');
    for (const [lit, v] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(lit, i)) {
        i += lit.length;
        return v;
      }
    }
    const num = match(NUMBER);
    if (num !== null) return number(num);
    return fail('unexpected token');
  };
  const object = (depth) => {
    const obj = {};
    const seen = new Set();
    ws();
    if (text[i] === '}') {
      i++;
      return obj;
    }
    for (;;) {
      ws();
      const key = string('member name');
      if (seen.has(key)) fail(`duplicate member "${key}"`);
      seen.add(key);
      ws();
      if (text[i++] !== ':') fail('expected ":"');
      Object.defineProperty(obj, key, { value: value(depth), enumerable: true, writable: true, configurable: true });
      ws();
      if (text[i] === ',') i++;
      else if (text[i] === '}') {
        i++;
        return obj;
      } else fail('expected "," or "}"');
    }
  };
  const array = (depth) => {
    const arr = [];
    ws();
    if (text[i] === ']') {
      i++;
      return arr;
    }
    for (;;) {
      arr.push(value(depth));
      ws();
      if (text[i] === ',') i++;
      else if (text[i] === ']') {
        i++;
        return arr;
      } else fail('expected "," or "]"');
    }
  };
  const result = value(0);
  ws();
  if (i !== text.length) fail('trailing data');
  return result;
}
