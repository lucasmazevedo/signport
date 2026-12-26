// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

// The Hub's part of the signing selection (ADR-0022), on the signer's own routes. The authorization and the certificate
// stay out of Inertia's page props, which the browser keeps in its history, so these calls do not go through the router.
// Nothing here is logged or stored.

import type { BridgeWindow, SelectionMaterial } from "@/signatures/selection-bridge";
import type { LabSelectionDependencies, SelectionGrant } from "@/signatures/selection-flow";

function csrfToken(): string {
  for (const part of document.cookie.split("; ")) {
    if (part.startsWith("XSRF-TOKEN=")) return decodeURIComponent(part.slice("XSRF-TOKEN=".length));
  }
  return "";
}

/** A redirect (a signed-out session) is never followed: it is no answer. */
function call(method: "GET" | "POST", url: string, signal: AbortSignal, body?: string): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method === "POST") headers["X-XSRF-TOKEN"] = csrfToken();
  return fetch(url, {
    method,
    headers,
    body,
    credentials: "same-origin",
    redirect: "manual",
    cache: "no-store",
    signal,
  });
}

async function field(response: Response, name: string): Promise<unknown> {
  if (response.status !== 200) return undefined;
  const payload: unknown = await response.json();
  return typeof payload === "object" && payload !== null ? (payload as Record<string, unknown>)[name] : undefined;
}

export function hubSelection(window: BridgeWindow, base: string): LabSelectionDependencies {
  const path = (requestId: string) => `${base}/assinaturas/${encodeURIComponent(requestId)}/selecao`;
  return {
    window,
    async recover(requestId, signal) {
      const state = await field(await call("GET", path(requestId), signal), "state");
      return state === "accepted" || state === "clear" ? state : "uncertain";
    },
    async authorize(requestId, signal): Promise<SelectionGrant> {
      const response = await call("POST", path(requestId), signal);
      if (response.status !== 200) throw new Error("no authorization");
      const payload = (await response.json()) as { authorization?: unknown; jti?: unknown } | null;
      const authorization = payload?.authorization;
      const jti = payload?.jti;
      if (typeof authorization !== "string" || typeof jti !== "string") throw new Error("no authorization");
      return {
        authorization,
        async submit(material: SelectionMaterial, submission: AbortSignal) {
          const reply = await call(
            "POST",
            `${path(requestId)}/certificado`,
            submission,
            JSON.stringify({ jti, ...material }),
          );
          // Only these two are definite. Anything else may or may not have been recorded.
          if (reply.status === 422) return "refused";
          if ((await field(reply, "state")) === "accepted") return "accepted";
          throw new Error("unknown");
        },
      };
    },
  };
}
