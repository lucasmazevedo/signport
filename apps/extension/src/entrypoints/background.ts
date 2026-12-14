// SPDX-License-Identifier: GPL-3.0-or-later
// Sole owner of native transport. No content script, page bridge or external message listener exists.

import { browser } from "wxt/browser";
import { defineBackground } from "wxt/utils/define-background";
import { NATIVE_HOST } from "../lib/config";
import { coalesce, internalOperation } from "../lib/internal";
import { diagnose, type NativeApi, readCapabilities } from "../lib/transport";

export default defineBackground(() => {
  const api: NativeApi = {
    connectNative: (host) => browser.runtime.connectNative(host),
    sendNativeMessage: (host, message) => browser.runtime.sendNativeMessage(host, message as object),
    lastError: () => browser.runtime.lastError?.message,
  };
  const transport = { api, host: NATIVE_HOST };
  const operations = {
    diagnose: coalesce(() => diagnose(transport)),
    capabilities: coalesce(() => readCapabilities(transport)),
  };
  browser.runtime.onMessage.addListener((message: unknown, sender, reply) => {
    const operation = internalOperation(message, sender, {
      id: browser.runtime.id,
      popupUrl: browser.runtime.getURL("/popup.html"),
    });
    if (operation === null) return false;
    void operations[operation]().then(reply);
    return true;
  });
});
