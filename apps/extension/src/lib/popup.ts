// SPDX-License-Identifier: GPL-3.0-or-later
// What the popup shows, apart from the DOM so that it can be tested: the order of the requests and the text of a
// failure. Text is handed to `show` as text, never as HTML.

import type { Failure } from "./errors";
import type { Outcome, VersionResult } from "./protocol";
import type { Capabilities } from "./transport";

export type Show = (id: string, text: string) => void;
export type Send = (message: { type: "diagnose" | "capabilities" }) => Promise<unknown>;

/** Only the two known values are shown; anything else is "unknown" and never echoed. */
export function sourceLabel(failed: Failure): string {
  return failed.source === "host" || failed.source === "extension" ? failed.source : "unknown";
}

export function showFailure(show: Show, failed: Failure): void {
  const versions = failed.versions
    ? ` Extension: ${failed.versions.client.join(", ")}. Host: ${failed.versions.host.join(", ") || "none"}.`
    : "";
  show("error", `${failed.code}: ${failed.message}${versions}`);
  show("source", sourceLabel(failed));
}

/** A failed diagnose ends the run: capabilities are never requested after it. */
export async function runDiagnostics(send: Send, show: Show): Promise<void> {
  const version = (await send({ type: "diagnose" })) as Outcome<VersionResult>;
  if (!version.ok) {
    show("status", "Not available");
    showFailure(show, version);
    return;
  }
  show("status", "Connected");
  show("application", version.value.applicationVersion);
  show("platform", version.value.platform);
  const capabilities = (await send({ type: "capabilities" })) as Outcome<Capabilities>;
  if (!capabilities.ok) {
    showFailure(show, capabilities);
    return;
  }
  const { digestAlgorithms, signatureAlgorithms, keyProviders } = capabilities.value.capabilities;
  show("protocol", String(capabilities.value.protocolVersion));
  show("algorithms", [...digestAlgorithms, ...signatureAlgorithms].join(", "));
  show("providers", keyProviders.join(", ") || "none");
}
