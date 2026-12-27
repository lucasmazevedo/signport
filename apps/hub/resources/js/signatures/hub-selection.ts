// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

// The Hub's part of the signing selection (ADR-0022), on the signer's own routes. The authorization and the certificate
// stay out of Inertia's page props, which the browser keeps in its history, so these calls do not go through the router.
// Nothing here is logged or stored.

import type { BridgeWindow, SelectionMaterial, SignInputs } from "@/signatures/selection-bridge";
import type { LabSelectionDependencies, SelectionGrant } from "@/signatures/selection-flow";

function csrfToken(): string {
  for (const part of document.cookie.split("; ")) {
    if (part.startsWith("XSRF-TOKEN=")) return decodeURIComponent(part.slice("XSRF-TOKEN=".length));
  }
  return "";
}

/** A redirect (a signed-out session) is never followed: it is no answer. */
function call(
  method: "GET" | "POST",
  url: string,
  signal: AbortSignal,
  body?: string,
  extra: Record<string, string> = {},
): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json", ...extra };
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

// The accepted selection each request was last shown with: what a withdrawal names, so that a click on an old page
// never withdraws a selection made since. It holds an identifier only and is gone with the page.
const shownSelections = new Map<string, string>();

export function hubSelection(window: BridgeWindow, base: string): LabSelectionDependencies {
  const path = (requestId: string) => `${base}/assinaturas/${encodeURIComponent(requestId)}/selecao`;
  // The routes of ADR-0023 are the API's, on the same origin and session, outside the App's base path.
  const attemptPath = (attemptId: string) => `/api/v1/local/attempts/${encodeURIComponent(attemptId)}/signature`;
  return {
    window,
    async start(requestId, material, signal) {
      const reply = await call(
        "POST",
        `/api/v1/local/signing-requests/${encodeURIComponent(requestId)}/attempts`,
        signal,
        JSON.stringify({ certificate_der_b64: material.certificateDerB64, chain_der_b64: material.chainDerB64 }),
      );
      if (reply.status === 201) return "started";
      if (reply.status === 409 || reply.status === 422) return "refused";
      throw new Error("unknown");
    },
    signing: {
      async issue(attemptId, idempotencyKey, signal): Promise<SignInputs | null> {
        const reply = await call(
          "POST",
          "/api/v1/local/authorizations",
          signal,
          JSON.stringify({ attempt_id: attemptId }),
          { "Idempotency-Key": idempotencyKey },
        );
        if (reply.status === 409 || reply.status === 422) return null;
        if (reply.status !== 201) throw new Error("no authorization");
        const issued = (await reply.json()) as Record<string, unknown> | null;
        const text = (name: string) => {
          const value = issued?.[name];
          if (typeof value !== "string") throw new Error("no authorization");
          return value;
        };
        return {
          attemptId,
          signedAttributesDigestB64: text("signed_attributes_digest_b64"),
          digestAlgorithm: text("digest_algorithm"),
          signatureAlgorithm: text("signature_algorithm"),
          certificateSha256: text("certificate_sha256"),
          authorization: text("jws"),
        };
      },
      async submit(attemptId, signature, signal) {
        const reply = await call(
          "POST",
          attemptPath(attemptId),
          signal,
          JSON.stringify({
            certificate_sha256: signature.certificateSha256,
            signature_algorithm: signature.signatureAlgorithm,
            signature_b64: signature.signatureB64,
          }),
        );
        if (reply.status === 200) return "received";
        if (reply.status === 409 || reply.status === 422) return "refused";
        throw new Error("unknown");
      },
    },
    async recover(requestId, signal) {
      const current = await call("GET", path(requestId), signal);
      const payload = current.status === 200 ? ((await current.json()) as Record<string, unknown> | null) : null;
      const state = payload?.state;
      if (state === "accepted" && typeof payload?.jti === "string") shownSelections.set(path(requestId), payload.jti);
      return state === "accepted" || state === "clear" ? state : "uncertain";
    },
    async withdraw(requestId, signal) {
      const jti = shownSelections.get(path(requestId));
      // Nothing was shown as accepted here: there is nothing this page may name.
      if (jti === undefined) return "refused";
      const reply = await call("POST", `${path(requestId)}/retirada`, signal, JSON.stringify({ jti }));
      if (reply.status === 409) return "refused";
      if ((await field(reply, "state")) === "clear") return "clear";
      throw new Error("unknown");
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
          if (reply.status === 200) shownSelections.set(path(requestId), jti);
          // Only these two are definite. Anything else may or may not have been recorded.
          if (reply.status === 422) return "refused";
          if ((await field(reply, "state")) === "accepted") return "accepted";
          throw new Error("unknown");
        },
      };
    },
  };
}
