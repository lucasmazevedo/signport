// SPDX-License-Identifier: GPL-3.0-or-later
// Sole owner of native transport and of the state of connected sites. One listener answers this extension's own popup
// and options page; the other takes the ports of its own page bridge (plan P3 §5). No external listener exists.

import { browser } from "wxt/browser";
import { defineBackground } from "wxt/utils/define-background";
import { Bridge } from "../lib/bridge";
import { ALLOW_LOCALHOST, BRIDGE_PORT, NATIVE_HOST } from "../lib/config";
import { coalesce, internalOperation, managementOperation, serve } from "../lib/internal";
import { SiteManager } from "../lib/manager";
import {
  diagnose,
  getTrustStatus,
  type NativeApi,
  type Outstanding,
  readCapabilities,
  removeTrust,
  selectCertificate,
  signHash,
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
    closeOperations: (origin) => bridge.close(origin),
  });

  // The page's own diagnostic state: a page that loops on detect never makes the options page wait or be refused.
  const pageOutstanding: Outstanding = { busy: false };
  const pageHost = coalesce(() => diagnose({ ...transport, outstanding: pageOutstanding }));
  const bridge: Bridge = new Bridge({
    extensionId: browser.runtime.id,
    extensionVersion: browser.runtime.getManifest().version,
    approved: (origin) => manager.approved(origin),
    host: () => pageHost(),
    select: (origin, authorization, signal) => selectCertificate(transport, origin, authorization, signal),
    sign: (origin, inputs, signal) => signHash(transport, origin, inputs, signal),
    // Monotonic: a change of the wall clock neither skips nor stretches a cooldown.
    now: () => performance.now(),
  });

  // One request per port: the port lives as long as the document that asked, so its end cancels the request.
  browser.runtime.onConnect.addListener((port) => {
    if (port.name !== BRIDGE_PORT) return;
    const gone = new AbortController();
    let taken = false;
    port.onDisconnect.addListener(() => gone.abort());
    port.onMessage.addListener((message: unknown) => {
      if (taken) return;
      taken = true;
      void bridge.handle(message, port.sender ?? {}, gone.signal).then((reply) => {
        if (gone.signal.aborted) return;
        try {
          if (reply !== null) port.postMessage(reply);
          else port.disconnect();
        } catch {
          // The document left between the answer and its delivery: nothing is delivered.
        }
      });
    });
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
