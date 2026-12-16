// SPDX-License-Identifier: GPL-3.0-or-later
// Shows what the service worker returns. Text is set as text, never parsed as HTML.

import { browser } from "wxt/browser";
import { runDiagnostics } from "../../lib/popup";

function show(id: string, text: string): void {
  const element = document.getElementById(id);
  if (element) element.textContent = text;
}

runDiagnostics((message) => browser.runtime.sendMessage(message), show)
  .catch(() => show("error", "The extension could not complete the diagnostic."))
  .finally(() => {
    document.body.dataset.done = "true";
  });
