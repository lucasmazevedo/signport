// SPDX-License-Identifier: GPL-3.0-or-later
// Sole owner of native transport. No content script, page bridge or external message listener exists.

import { browser } from "wxt/browser";
import { defineBackground } from "wxt/utils/define-background";
import { NATIVE_HOST } from "../lib/config";
import { coalesce, internalOperation, serve } from "../lib/internal";
import { diagnose, type NativeApi, type Outstanding, readCapabilities } from "../lib/transport";

export default defineBackground(() => {
  const api: NativeApi = {
    connectNative: (host) => browser.runtime.connectNative(host),
    sendNativeMessage: (host, message) => browser.runtime.sendNativeMessage(host, message as object),
    lastError: () => browser.runtime.lastError?.message,
  };
  const transport = { api, host: NATIVE_HOST };
  // Lives and dies with the worker: a restarted worker forgets an unresolved call (plan P3 D6).
  const outstanding: Outstanding = { busy: false };
  const operations = {
    diagnose: coalesce(() => diagnose({ ...transport, outstanding })),
    capabilities: coalesce(() => readCapabilities(transport)),
  };
  browser.runtime.onMessage.addListener((message: unknown, sender, reply) => {
    const operation = internalOperation(message, sender, {
      id: browser.runtime.id,
      popupUrl: browser.runtime.getURL("/popup.html"),
    });
    if (operation === null) return false;
    serve(operations[operation], reply);
    return true;
  });
});
