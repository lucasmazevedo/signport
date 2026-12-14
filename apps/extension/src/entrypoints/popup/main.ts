// SPDX-License-Identifier: GPL-3.0-or-later
// Shows what the service worker returns. Text is set as text, never parsed as HTML.

import { browser } from "wxt/browser";
import type { Failure } from "../../lib/errors";
import type { Outcome, VersionResult } from "../../lib/protocol";
import type { Capabilities } from "../../lib/transport";

function show(id: string, text: string): void {
  const element = document.getElementById(id);
  if (element) element.textContent = text;
}

function showFailure(failed: Failure): void {
  const versions = failed.versions
    ? ` Extension: ${failed.versions.client.join(", ")}. Host: ${failed.versions.host.join(", ") || "none"}.`
    : "";
  show("error", `${failed.code}: ${failed.message}${versions}`);
}

async function run(): Promise<void> {
  const version: Outcome<VersionResult> = await browser.runtime.sendMessage({ type: "diagnose" });
  if (!version.ok) {
    show("status", "Not available");
    showFailure(version);
    return;
  }
  show("status", "Connected");
  show("application", version.value.applicationVersion);
  show("platform", version.value.platform);
  const capabilities: Outcome<Capabilities> = await browser.runtime.sendMessage({ type: "capabilities" });
  if (!capabilities.ok) {
    showFailure(capabilities);
  } else {
    const { digestAlgorithms, signatureAlgorithms, keyProviders } = capabilities.value.capabilities;
    show("protocol", String(capabilities.value.protocolVersion));
    show("algorithms", [...digestAlgorithms, ...signatureAlgorithms].join(", "));
    show("providers", keyProviders.join(", ") || "none");
  }
}

run()
  .catch(() => show("error", "The extension could not complete the diagnostic."))
  .finally(() => {
    document.body.dataset.done = "true";
  });
