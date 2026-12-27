// @vitest-environment-options {"url": "https://app.example.test/"}
// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SignatureRow } from "@/documents/types";
import type { SharedProps } from "@/lib/types";

let shared: SharedProps;

vi.mock("@inertiajs/react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@inertiajs/react")>();
  return {
    ...actual,
    usePage: () => ({ props: shared, url: "/assinaturas" }),
    Head: () => null,
    router: { visit: () => {}, post: () => {}, get: () => {}, reload: () => {} },
  };
});
vi.mock("@/documents/pdf-viewer", () => ({ PdfViewer: () => <div /> }));

const { default: Show } = await import("@/pages/app/signatures/show");
const { hubSelection } = await import("@/signatures/hub-selection");

const ORIGIN = "https://app.example.test";
const ID = "0190a000-0000-7000-8000-0000000000aa";
const PATH = `/assinaturas/${ID}/selecao`;
const JWS = "c3ludGhldGlj.cGF5bG9hZA.c2lnbmF0dXJl";
// A DER SEQUENCE that is no certificate.
const DER = btoa("\x30\x03\x02\x01\x01");

const request: SignatureRow = {
  id: ID,
  name: "sintetico.pdf",
  version: 1,
  sizeBytes: 2048,
  purpose: "Assinatura de documento",
  status: "open",
  own: true,
  versionAt: "2026-12-19T12:00:00Z",
  expiresAt: null,
  attempt: null,
  attemptId: null,
  resultReceived: false,
  returnUrl: null,
  resultState: "awaiting_signature",
};

/** The content script of the extension, answering what the page posts to itself. */
function extension() {
  const operations: string[] = [];
  const listener = (event: MessageEvent) => {
    const message = event.data;
    if (message?.direction !== "request") return;
    operations.push(message.operation);
    const result =
      message.operation === "detect"
        ? { extensionVersion: "0.1.0", host: { available: true, applicationVersion: "0.2.0", protocolVersion: 2 } }
        : { selectionId: "0190a000-0000-7000-8000-0000000000ee", certificateDerB64: DER, chainDerB64: [DER] };
    window.dispatchEvent(
      new MessageEvent("message", {
        data: {
          channel: "signport",
          version: 1,
          direction: "response",
          requestId: message.requestId,
          operation: message.operation,
          success: true,
          result,
        },
        origin: ORIGIN,
        source: window,
      }),
    );
  };
  return { operations, listener };
}

type Call = { url: string; init: RequestInit };

/** The three routes, with the given answers. */
function hub(answers: { state?: string; receipt?: Response; issue?: Response }) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
    if (url.endsWith("/certificado")) return answers.receipt ?? json({ state: "accepted" });
    if (init.method === "GET") return json({ state: answers.state ?? "clear" });
    return answers.issue ?? json({ authorization: JWS, jti: "synthetic-jti" });
  });
  return calls;
}

let host: ReturnType<typeof extension>;
// jsdom delivers postMessage without origin or source, so the delivery is made here.
beforeEach(() => {
  host = extension();
  vi.spyOn(window, "postMessage").mockImplementation((message: unknown) => {
    host.listener({ data: message } as MessageEvent);
  });
  document.cookie = "XSRF-TOKEN=synthetic%3Dtoken";
  shared = {
    surface: "app",
    basePath: "",
    development: true,
    urls: { app: ORIGIN, console: "https://console.example.test" },
    auth: { user: { name: "Pessoa Sintética", email: "pessoa@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
    flash: { status: null },
  } as unknown as SharedProps;
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const page = (selectionOpen?: boolean) =>
  render(<Show request={request} timeline={[]} selectionOpen={selectionOpen} />);
const button = (name: string) => screen.getByRole("button", { name });
const shown = () => screen.getByTestId("selection-result").textContent;
const settle = () => act(async () => void (await new Promise((done) => setTimeout(done, 20))));

async function choose() {
  await settle();
  fireEvent.click(button("Verificar conexão"));
  await settle();
  fireEvent.click(button("Selecionar certificado"));
  await settle();
}

describe("certificate selection against the Hub routes", () => {
  it("consults, asks for an authorization and hands the certificate back once", async () => {
    const calls = hub({});
    const rendered = page(true);
    await choose();

    expect(calls.map((c) => [c.init.method, c.url])).toEqual([
      ["GET", PATH],
      ["POST", PATH],
      ["POST", `${PATH}/certificado`],
    ]);
    expect(host.operations).toEqual(["detect", "selectCertificate"]);
    expect(JSON.parse(String(calls[2]?.init.body))).toStrictEqual({
      jti: "synthetic-jti",
      certificateDerB64: DER,
      chainDerB64: [DER],
    });
    for (const { init } of calls) {
      expect(init.redirect).toBe("manual");
      expect(init.credentials).toBe("same-origin");
      expect(init.cache).toBe("no-store");
      expect((init.headers as Record<string, string>)["X-XSRF-TOKEN"]).toBe(
        init.method === "POST" ? "synthetic=token" : undefined,
      );
    }
    expect(shown()).toContain("Nada foi assinado");
    expect(rendered.container.innerHTML).not.toContain(DER);
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it("does nothing at all where the service did not offer it", async () => {
    const calls = hub({});
    for (const open of [undefined, false]) {
      const rendered = page(open);
      await settle();
      expect(screen.queryByRole("button", { name: "Verificar conexão" })).toBeNull();
      rendered.unmount();
    }
    expect(calls).toEqual([]);
  });

  it("offers nothing where the Console shares the App host, whatever the service says", async () => {
    const calls = hub({});
    shared = { ...shared, urls: { app: ORIGIN, console: `${ORIGIN}/console` } };
    page(true);
    await settle();
    expect(screen.queryByRole("button", { name: "Verificar conexão" })).toBeNull();
    expect(calls).toEqual([]);
  });

  it("shows an earlier acceptance and asks for nothing new", async () => {
    const calls = hub({ state: "accepted" });
    page(true);
    await settle();
    fireEvent.click(button("Verificar conexão"));
    await settle();
    expect(screen.queryByRole("button", { name: "Selecionar certificado" })).toBeNull();
    expect(shown()).toContain("Nada foi assinado");
    expect(calls).toHaveLength(1);
    expect(host.operations).toEqual(["detect"]);
  });

  it.each([
    [422, "não foi aceito"],
    [409, "Não sabemos"],
    [503, "Não sabemos"],
    [302, "Não sabemos"],
  ])("reads a receipt answered with %i", async (status, text) => {
    hub({ receipt: new Response(null, { status }) });
    page(true);
    await choose();
    expect(shown()).toContain(text);
  });

  it("does not reach the extension when no authorization is issued", async () => {
    hub({ issue: new Response(null, { status: 429 }) });
    page(true);
    await choose();
    expect(host.operations).toEqual(["detect"]);
    expect(shown()).toContain("Nenhum certificado foi enviado");
  });
});

describe("attempt, authorization and signature against the Hub routes", () => {
  const ATTEMPT = "0190a000-0000-7000-8000-0000000000bb";
  const signal = new AbortController().signal;
  const material = { certificateDerB64: DER, chainDerB64: [DER] };
  const signature = { certificateSha256: "a".repeat(64), signatureAlgorithm: "RSA_PKCS1_V1_5", signatureB64: "c2ln" };

  function answer(status: number, body: unknown = {}) {
    const calls: Call[] = [];
    vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response(JSON.stringify(body), { status });
    });
    return calls;
  }

  const headers = (call: Call | undefined) => call?.init.headers as Record<string, string>;

  it("starts with the certificate, on the API routes and with the signer's token", async () => {
    const calls = answer(201, { attempt_id: ATTEMPT });
    expect(await hubSelection(window, "/app").start?.(ID, material, signal)).toBe("started");
    expect(calls[0]?.url).toBe(`/api/v1/local/signing-requests/${ID}/attempts`);
    expect(JSON.parse(String(calls[0]?.init.body))).toStrictEqual({
      certificate_der_b64: DER,
      chain_der_b64: [DER],
    });
    expect(headers(calls[0])["X-XSRF-TOKEN"]).toBe("synthetic=token");
    expect(calls[0]?.init).toMatchObject({ redirect: "manual", credentials: "same-origin", cache: "no-store" });
  });

  it("asks for the authorization with a key and reads every signing input", async () => {
    const issued = {
      jws: JWS,
      signed_attributes_digest_b64: "ZGlnZXN0",
      digest_algorithm: "SHA-256",
      signature_algorithm: "RSA_PKCS1_V1_5",
      certificate_sha256: "a".repeat(64),
    };
    const calls = answer(201, issued);
    const signing = hubSelection(window, "").signing;
    expect(await signing?.issue(ATTEMPT, "synthetic-key-0001", signal)).toStrictEqual({
      attemptId: ATTEMPT,
      signedAttributesDigestB64: "ZGlnZXN0",
      digestAlgorithm: "SHA-256",
      signatureAlgorithm: "RSA_PKCS1_V1_5",
      certificateSha256: "a".repeat(64),
      authorization: JWS,
    });
    expect(calls[0]?.url).toBe("/api/v1/local/authorizations");
    expect(headers(calls[0])["Idempotency-Key"]).toBe("synthetic-key-0001");
    answer(201, { ...issued, jws: undefined });
    await expect(signing?.issue(ATTEMPT, "synthetic-key-0001", signal)).rejects.toThrow();
  });

  it("hands the signature over under the names of the contract", async () => {
    const calls = answer(200, { attempt_id: ATTEMPT, repeated: false });
    expect(await hubSelection(window, "").signing?.submit(ATTEMPT, signature, signal)).toBe("received");
    expect(calls[0]?.url).toBe(`/api/v1/local/attempts/${ATTEMPT}/signature`);
    expect(JSON.parse(String(calls[0]?.init.body))).toStrictEqual({
      certificate_sha256: signature.certificateSha256,
      signature_algorithm: signature.signatureAlgorithm,
      signature_b64: signature.signatureB64,
    });
  });

  it.each([409, 422])("takes %i as a definite refusal and anything else as unknown", async (status) => {
    const routes = hubSelection(window, "");
    answer(status);
    expect(await routes.start?.(ID, material, signal)).toBe("refused");
    expect(await routes.signing?.issue(ATTEMPT, "synthetic-key-0001", signal)).toBeNull();
    expect(await routes.signing?.submit(ATTEMPT, signature, signal)).toBe("refused");
    answer(503);
    await expect(routes.start?.(ID, material, signal)).rejects.toThrow();
    await expect(routes.signing?.issue(ATTEMPT, "synthetic-key-0001", signal)).rejects.toThrow();
    await expect(routes.signing?.submit(ATTEMPT, signature, signal)).rejects.toThrow();
  });
});

describe("withdrawal against the Hub routes", () => {
  const JTI = "0190a000-0000-7000-8000-0000000000cc";
  const signal = () => new AbortController().signal;
  const serve = (replies: [number, unknown][]) => {
    const calls: [string, string, unknown][] = [];
    vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
      calls.push([init.method ?? "GET", url, init.body]);
      const [status, body] = replies.shift() ?? [500, {}];
      return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    });
    return calls;
  };
  const accepted: [number, unknown] = [200, { state: "accepted", jti: JTI }];
  const outcome = (routes: ReturnType<typeof hubSelection>) => routes.withdraw?.(ID, signal()).catch(() => "unknown");
  afterEach(() => vi.unstubAllGlobals());

  it("names the selection the page was shown, not whatever is current at the click", async () => {
    const calls = serve([accepted, [200, { state: "clear" }]]);
    const routes = hubSelection(window, "/shown");
    expect(await routes.recover?.(ID, signal())).toBe("accepted");
    expect(await outcome(routes)).toBe("clear");
    expect(calls[1]).toStrictEqual(["POST", `/shown${PATH}/retirada`, JSON.stringify({ jti: JTI })]);
    expect(calls).toHaveLength(2);
  });

  it("sends nothing when the page was shown no accepted selection", async () => {
    const calls = serve([]);
    expect(await outcome(hubSelection(window, "/none"))).toBe("refused");
    expect(calls).toHaveLength(0);
  });

  it.each<[number, string]>([
    [409, "refused"],
    [500, "unknown"],
  ])("reads status %i of the withdrawal as %s", async (status, expected) => {
    serve([accepted, [status, {}]]);
    const routes = hubSelection(window, `/s${status}`);
    await routes.recover?.(ID, signal());
    expect(await outcome(routes)).toBe(expected);
  });
});
