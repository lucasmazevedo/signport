// SPDX-License-Identifier: GPL-3.0-or-later
// Sole owner of native transport and of the state of connected sites. No content script, page bridge or external
// message listener exists: the only listener answers this extension's own popup and options page (plan P3 §5).

import { browser } from "wxt/browser";
import { defineBackground } from "wxt/utils/define-background";
import { ALLOW_LOCALHOST, NATIVE_HOST } from "../lib/config";
import { coalesce, internalOperation, managementOperation, serve } from "../lib/internal";
import { SiteManager } from "../lib/manager";
import {
  diagnose,
  getTrustStatus,
  type NativeApi,
  type Outstanding,
  readCapabilities,
  removeTrust,
} from "../lib/transport";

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
  const hostState = coalesce(() => diagnose({ ...transport, outstanding }));
  const manager = new SiteManager({
    storage: browser.storage.local,
    permissions: browser.permissions,
    scripting: browser.scripting,
    trust: {
      status: (issuer) => getTrustStatus(transport, issuer),
      remove: (issuer, instanceId) => removeTrust(transport, issuer, instanceId),
    },
    policy: { allowLocalhost: ALLOW_LOCALHOST },
    now: () => new Date(),
  });

  // Registrations and approvals are made to agree at install, update, start-up and whenever a permission changes,
  // including a permission removed outside the extension (plan P3 §4). Nothing here can create trust.
  const reconcile = (): void => {
    manager.reconcile().catch(() => undefined);
  };
  browser.runtime.onInstalled.addListener(reconcile);
  browser.runtime.onStartup.addListener(reconcile);
  browser.permissions.onRemoved.addListener(reconcile);
  browser.permissions.onAdded.addListener(reconcile);

  browser.runtime.onMessage.addListener((message: unknown, sender, reply) => {
    const own = {
      id: browser.runtime.id,
      popupUrl: browser.runtime.getURL("/popup.html"),
      optionsUrl: browser.runtime.getURL("/options.html"),
      // The origin of the extension's own pages, taken from the browser's own URL rather than parsed as a web URL.
      origin: browser.runtime.getURL("/").replace(/\/$/, ""),
    };
    const internal = internalOperation(message, sender, own);
    if (internal !== null) {
      serve(operations[internal], reply);
      return true;
    }
    const request = managementOperation(message, sender, own);
    if (request === null) return false;
    const answer = (): Promise<unknown> | null => {
      switch (request.type) {
        case "host":
          return hostState();
        case "list":
          return manager.list();
        case "check":
          return manager.check(request.origin);
        case "approve":
          return manager.approve(request.origin);
        case "revoke":
          return manager.revoke(request.origin);
      }
    };
    serve(answer, reply);
    return true;
  });
});
