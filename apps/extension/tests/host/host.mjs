// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic native messaging host, org.signport.extensiontest (plan P3 §7, D1). Test only and never shipped:
// it answers fixed fixtures and touches no certificate, key, trust store, Hub, Engine or network. It logs
// nothing. The behaviour is read from the file named by its first argument, "ok" when there is none.
import { readFileSync } from "node:fs";

export const VERSION = {
  applicationVersion: "0.0.0-synthetic",
  supportedProtocolVersions: [1],
  capabilities: ["getVersion", "getCapabilities"],
  platform: "windows-x64",
};
export const CAPABILITIES = {
  digestAlgorithms: ["SHA-256"],
  signatureAlgorithms: ["RSA_PKCS1_V1_5"],
  keyProviders: [],
  maxMessageBytes: 262_144,
};
const LIMIT = 262_144;

export function frame(message) {
  const body = Buffer.from(JSON.stringify(message), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32LE(body.length);
  return Buffer.concat([header, body]);
}

/** Returns what to write, or null to end the process without answering. An empty buffer is silence. */
export function answer(scenario, request) {
  const { requestId, action } = request;
  const success = (result, id = requestId) => frame({ protocol: 1, requestId: id, success: true, result });
  const result = action === "getVersion" ? VERSION : action === "getCapabilities" ? CAPABILITIES : null;
  if (scenario === "exit" || result === null) return null;
  if (scenario === "silent") return Buffer.alloc(0);
  if (scenario === "malformed") return frame({ success: true });
  if (scenario === "wrong-id") return success(result, "01936f3c-0000-7000-8000-000000000000");
  if (scenario === "unsupported") return success({ ...VERSION, supportedProtocolVersions: [2] });
  return success(result);
}

function main(scenarioFile) {
  const scenario = scenarioFile ? readFileSync(scenarioFile, "utf8").trim() : "ok";
  let buffered = Buffer.alloc(0);
  process.stdin.on("data", (chunk) => {
    buffered = Buffer.concat([buffered, chunk]);
    while (buffered.length >= 4) {
      const length = buffered.readUInt32LE(0);
      if (length > LIMIT) process.exit(1);
      if (buffered.length < 4 + length) return;
      const request = JSON.parse(buffered.subarray(4, 4 + length).toString("utf8"));
      buffered = buffered.subarray(4 + length);
      const reply = answer(scenario, request);
      if (reply === null) process.exit(0);
      process.stdout.write(reply);
    }
  });
}

// The registered wrapper passes this flag, so importing the module in a test starts nothing.
if (process.argv[2] === "--serve") main(process.argv[3]);
