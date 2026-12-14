// SPDX-License-Identifier: GPL-3.0-or-later
// Ajv standalone validators generated from the canonical protocol 1 schemas (plan P3 §4). Nothing compiles a
// schema at run time. The schemas are read, never changed.
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { _ } from "ajv";
import Ajv2020 from "ajv/dist/2020.js";
import standaloneCode from "ajv/dist/standalone/index.js";
import addFormats from "ajv-formats";

const root = new URL("../", import.meta.url);
const schemas = new URL("../../../packages/protocol/schemas/", import.meta.url);
const NATIVE = "https://signport.invalid/schemas/v1/native/";

/** What the service worker imports. */
export const PRODUCT = {
  validateRequest: `${NATIVE}request.schema.json`,
  validateResponse: `${NATIVE}response.schema.json`,
  validateGetVersionResult: `${NATIVE}results.schema.json#/$defs/GetVersionResult`,
  validateGetCapabilitiesResult: `${NATIVE}results.schema.json#/$defs/GetCapabilitiesResult`,
};
/** Results of operations D1 does not send: generated for the fixture tests only, never bundled. */
const TEST_ONLY = {
  validateListCertificatesResult: `${NATIVE}results.schema.json#/$defs/ListCertificatesResult`,
  validateReadCertificateResult: `${NATIVE}results.schema.json#/$defs/ReadCertificateResult`,
  validateSignHashResult: `${NATIVE}results.schema.json#/$defs/SignHashResult`,
};

async function load() {
  const names = await readdir(schemas, { recursive: true });
  const files = names.filter((name) => name.endsWith(".schema.json")).sort();
  return Promise.all(files.map(async (name) => JSON.parse(await readFile(new URL(name, schemas), "utf8"))));
}

/** Standalone code still uses require() for its runtime helpers: hoist each one to a static import. */
function toModule(code) {
  const imports = new Map();
  const body = code.replace(/require\("([^"]+)"\)(?:\.([A-Za-z]+))?/g, (_all, specifier, member = "default") => {
    const id = `dep${imports.size}`;
    const key = `${specifier} ${member}`;
    if (!imports.has(key)) imports.set(key, { id, specifier, member });
    return imports.get(key).id;
  });
  // A CommonJS helper is seen as its exports object by Node and as its default export by the bundler.
  const header = [...imports.values()].map(
    ({ id, specifier, member }) =>
      `import * as ${id}Module from "${specifier}.js";\n` +
      `const ${id} = ${id}Module.${member}?.${member} ?? ${id}Module.${member} ?? ${id}Module.default?.${member};`,
  );
  if (/\brequire\(/.test(body)) throw new Error("generated validators still call require()");
  return `${header.join("\n")}\n${body}`;
}

function generate(documents, refs) {
  const ajv = new Ajv2020({
    // As packages/protocol/tests/support/schemas.mjs, except allErrors: the worker only needs yes or no.
    strict: true,
    strictRequired: false,
    strictTypes: false,
    code: { source: true, esm: true, formats: _`require("ajv-formats/dist/formats").fullFormats` },
  });
  addFormats(ajv);
  for (const document of documents) ajv.addSchema(document);
  return toModule(standaloneCode(ajv, refs).replace(/^"use strict";/, ""));
}

export async function generateValidators() {
  const documents = await load();
  for (const [directory, refs] of [
    ["src/generated", PRODUCT],
    ["tests/generated", { ...PRODUCT, ...TEST_ONLY }],
  ]) {
    const out = new URL(`${directory}/`, root);
    await mkdir(out, { recursive: true });
    await writeFile(new URL("validators.js", out), generate(documents, refs));
    const types = Object.keys(refs).map((name) => `export declare const ${name}: (data: unknown) => boolean;`);
    await writeFile(new URL("validators.d.ts", out), `${types.join("\n")}\n`);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await generateValidators();
