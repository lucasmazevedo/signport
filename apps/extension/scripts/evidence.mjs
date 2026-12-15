// SPDX-License-Identifier: GPL-3.0-or-later
// Lifecycle of the build evidence. `.output/evidence.json` exists only after BOTH the build campaign (eight
// builds, determinism, equivalence, resolved configuration, bundled packages) and the artifact verification passed.
// Until then the campaign leaves `evidence-pending.json`, which no consumer accepts. A failed campaign or a failed
// verification removes both files, so a previous success can never be mistaken for the result of a later run. A
// digest alone does not show that the campaign succeeded: the record states it and is validated as a whole.
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ARTIFACTS, BROWSERS } from "./artifacts.mjs";

export const PENDING = "evidence-pending.json";
export const FINAL = "evidence.json";
export const STATUS_PENDING = "pending-artifact-verification";
export const STATUS_COMPLETE = "complete";
const SHA256 = /^[0-9a-f]{64}$/;

const json = (value) => `${JSON.stringify(value, null, 1)}\n`;
const names = () => Object.keys(ARTIFACTS).flatMap((artifact) => BROWSERS.map((b) => `${artifact}/${b}-mv3`));

async function removeBoth(dir) {
  await rm(join(dir, FINAL), { force: true });
  await rm(join(dir, PENDING), { force: true });
}

/** Called once at the start of a campaign: nothing from an earlier run survives it. */
export async function invalidate(dir) {
  await mkdir(dir, { recursive: true });
  await removeBoth(dir);
}

/** End of the build campaign. With any failure neither file exists afterwards. */
export async function concludeCampaign(dir, report, failures) {
  await removeBoth(dir);
  if (failures.length > 0) return { ok: false, failures };
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, PENDING), json({ ...report, status: STATUS_PENDING }));
  return { ok: true, failures: [] };
}

/** Structural validation of an evidence record; used before publication and by every consumer. */
export function validateEvidence(record, { requireComplete }) {
  const failures = [];
  if (record === null || typeof record !== "object" || Array.isArray(record)) return ["evidence is not an object"];
  const expectedStatus = requireComplete ? STATUS_COMPLETE : STATUS_PENDING;
  if (record.status !== expectedStatus) failures.push(`evidence status is ${JSON.stringify(record.status)}`);
  if (typeof record.artifacts !== "object" || record.artifacts === null) return [...failures, "no artifacts"];
  for (const name of names()) {
    const entry = record.artifacts[name];
    if (!entry || typeof entry.digest !== "string" || !SHA256.test(entry.digest)) failures.push(`${name}: no digest`);
    else if (entry.repeatIdentical !== true) failures.push(`${name}: not shown to repeat identically`);
    if (entry && (typeof entry.files !== "object" || entry.files === null)) failures.push(`${name}: no inventory`);
    if (requireComplete) {
      const check = record.artifactChecks?.[name];
      if (!check || !Number.isInteger(check.controls) || check.controls <= 0 || check.rejected !== check.controls) {
        failures.push(`${name}: artifact verification not recorded as complete`);
      }
    }
  }
  for (const browser of BROWSERS) {
    const equivalence = record[`equivalence-${browser}`];
    if (!equivalence || !Array.isArray(equivalence.unexplained) || equivalence.unexplained.length > 0) {
      failures.push(`${browser}: candidate and synthetic equivalence not established`);
    }
    const bundled = record[`bundled-${browser}`];
    if (!Array.isArray(bundled) || bundled.length === 0) failures.push(`${browser}: bundled packages not recorded`);
    if (record[`injectedRuntime-${browser}`]?.present !== true) failures.push(`${browser}: runtime helpers not found`);
  }
  return failures;
}

/** After a successful artifact verification: validate the pending record, then publish it by one rename. */
export async function publish(dir, pending, checks) {
  const failures = validateEvidence(pending, { requireComplete: false });
  if (failures.length > 0) throw new Error(`evidence not published: ${failures.join("; ")}`);
  const record = { ...pending, status: STATUS_COMPLETE, artifactChecks: checks };
  const complete = validateEvidence(record, { requireComplete: true });
  if (complete.length > 0) throw new Error(`evidence not published: ${complete.join("; ")}`);
  const temporary = join(dir, `${FINAL}.tmp`);
  await writeFile(temporary, json(record));
  await rename(temporary, join(dir, FINAL));
  await rm(join(dir, PENDING), { force: true });
  return record;
}

/** A failed verification leaves no evidence at all. */
export async function withdraw(dir) {
  await removeBoth(dir);
  await rm(join(dir, `${FINAL}.tmp`), { force: true });
}

/**
 * What the browser runner may use: the artifact digests of a COMPLETE record, otherwise nothing (an empty object,
 * so that every artifact digest is then reported as differing) and the reasons why.
 */
export async function loadEvidence(dir) {
  try {
    const record = JSON.parse(await readFile(join(dir, FINAL), "utf8"));
    const problems = validateEvidence(record, { requireComplete: true });
    return problems.length > 0 ? { artifacts: {}, problems } : { artifacts: record.artifacts, problems: [] };
  } catch {
    return { artifacts: {}, problems: ["no readable build evidence"] };
  }
}
