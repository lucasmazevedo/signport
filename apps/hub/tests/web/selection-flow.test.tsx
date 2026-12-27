// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SignatureRow } from "@/documents/types";
import type { SharedProps } from "@/lib/types";
import type { SelectionMaterial } from "@/signatures/selection-bridge";
import type { LabSelectionDependencies, SelectionGrant } from "@/signatures/selection-flow";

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
const { LabSigningSelection, SignPanel, HUB_TIMEOUT_MS, SELECT_TIMEOUT_MS, SIGN_TIMEOUT_MS } = await import(
  "@/signatures/selection-flow"
);

const ORIGIN = "https://a.test";
const JWS = "c3ludGhldGlj.cGF5bG9hZA.c2lnbmF0dXJl";
// A DER SEQUENCE that is no certificate.
const DER = btoa("\x30\x03\x02\x01\x01");

const row = (over: Partial<SignatureRow> = {}): SignatureRow => ({
  id: "0190a000-0000-7000-8000-0000000000aa",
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
  ...over,
});

type Posted = { message: { requestId: string; operation: string; payload: unknown }; target: string };

function fakeWindow(origin = ORIGIN) {
  const listeners = new Set<(event: MessageEvent) => void>();
  const posted: Posted[] = [];
  const emit = (data: unknown, over: { origin?: string; source?: unknown } = {}) => {
    for (const listener of [...listeners]) {
      listener({ data, origin, source: target, ...over } as unknown as MessageEvent);
    }
  };
  const target = {
    location: { origin },
    top: null as unknown,
    postMessage(message: unknown, targetOrigin: string) {
      posted.push({ message: message as Posted["message"], target: targetOrigin });
      // A page also receives what it posts to itself.
      emit(message);
    },
    addEventListener(_: "message", listener: (event: MessageEvent) => void) {
      listeners.add(listener);
    },
    removeEventListener(_: "message", listener: (event: MessageEvent) => void) {
      listeners.delete(listener);
    },
  };
  target.top = target;
  return { target, posted, listeners, emit };
}

type Recover = NonNullable<LabSelectionDependencies["recover"]>;
type Recovered = Awaited<ReturnType<Recover>>;

function laboratory(over: Partial<SelectionGrant> = {}, recover?: Recover) {
  const page = fakeWindow();
  const submit = vi.fn<(material: SelectionMaterial, signal: AbortSignal) => Promise<"accepted" | "refused">>(
    async () => "accepted",
  );
  const authorize = vi.fn<LabSelectionDependencies["authorize"]>(async () => ({
    authorization: JWS,
    submit,
    ...over,
  }));
  const dependencies = { window: page.target, authorize, recover };
  const view = (request: SignatureRow = row()) => (
    <LabSigningSelection.Provider value={dependencies}>
      <Show request={request} timeline={[]} />
    </LabSigningSelection.Provider>
  );
  const last = () => {
    const found = page.posted.at(-1);
    if (!found) throw new Error("nothing posted");
    return found;
  };
  return { ...page, submit, authorize, view, last };
}

const reply = (requestId: string, operation: string, result: unknown) => ({
  channel: "signport",
  version: 1,
  direction: "response",
  requestId,
  operation,
  success: true,
  result,
});
const selected = { selectionId: "0190a000-0000-7000-8000-0000000000ee", certificateDerB64: DER, chainDerB64: [DER] };
const detected = (protocolVersion: number) => ({
  extensionVersion: "0.1.0",
  host: { available: true, applicationVersion: "0.2.0", protocolVersion },
});

const flush = () => act(async () => void (await vi.advanceTimersByTimeAsync(0)));
const wait = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));
const button = (name: string) => screen.getByRole("button", { name });
const shown = () => screen.getByTestId("selection-result").textContent;
type Lab = ReturnType<typeof laboratory>;

async function detect(lab: Lab, protocolVersion = 2) {
  // The panel asks by itself when shown; a later check is the button.
  if (button("Verificar conexão").getAttribute("aria-disabled") !== "true") {
    fireEvent.click(button("Verificar conexão"));
  }
  await act(async () => lab.emit(reply(lab.last().message.requestId, "detect", detected(protocolVersion))));
}

async function toSelecting(lab: Lab) {
  await detect(lab);
  fireEvent.click(button("Selecionar certificado"));
  await flush();
}

async function answer(lab: Lab, result: unknown = selected) {
  await act(async () => lab.emit(reply(lab.last().message.requestId, "selectCertificate", result)));
  await flush();
}

beforeEach(() => {
  vi.useFakeTimers();
  shared = {
    surface: "app",
    basePath: "",
    development: true,
    urls: { app: ORIGIN, console: "https://c.test" },
    auth: { user: { name: "Pessoa Sintética", email: "pessoa@example.test" } },
    workspace: { name: "Espaço pessoal", kind: "personal" },
    flash: { status: null },
  } as unknown as SharedProps;
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("laboratory certificate selection", () => {
  it("posts only to its own origin, hands the material over once and keeps nothing", async () => {
    const log = vi.spyOn(console, "log");
    const lab = laboratory();
    const rendered = render(lab.view());
    // Shown, it asks for the connection once and for nothing else.
    expect(lab.posted.map((p) => p.message.operation)).toEqual(["detect"]);
    await toSelecting(lab);
    expect(lab.authorize).toHaveBeenCalledWith(row().id, expect.any(AbortSignal));
    expect(lab.last().target).toBe(ORIGIN);
    expect(lab.last().message).toStrictEqual({
      channel: "signport",
      version: 1,
      direction: "request",
      requestId: expect.any(String),
      operation: "selectCertificate",
      payload: { authorization: JWS },
    });
    await answer(lab);
    expect(lab.submit).toHaveBeenCalledTimes(1);
    expect(lab.submit.mock.calls[0]?.[0]).toStrictEqual({ certificateDerB64: DER, chainDerB64: [DER] });
    expect(shown()).toContain("Nada foi assinado");
    expect(rendered.container.innerHTML).not.toContain(JWS);
    expect(rendered.container.innerHTML).not.toContain(DER);
    expect(log).not.toHaveBeenCalled();
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(lab.listeners.size).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(screen.queryByRole("button", { name: "Selecionar certificado" })).toBeNull();
    expect(lab.authorize).toHaveBeenCalledTimes(1);
  });

  it("offers no selection to an application that does not speak protocol 2", async () => {
    const lab = laboratory();
    render(lab.view());
    await detect(lab, 1);
    expect(screen.queryByRole("button", { name: "Selecionar certificado" })).toBeNull();
  });

  it("ignores other sources, origins, identifiers and its own message", async () => {
    const lab = laboratory();
    render(lab.view());
    await toSelecting(lab);
    const good = reply(lab.last().message.requestId, "selectCertificate", selected);
    await act(async () => {
      lab.emit(good, { source: {} });
      lab.emit(good, { origin: "https://c.test" });
      lab.emit({ ...good, requestId: "0190a000-0000-7000-8000-0000000000cc" });
      lab.emit({ ...good, direction: "request" });
    });
    expect(lab.submit).not.toHaveBeenCalled();
    expect(shown()).toContain("Aguardando");
  });

  it.each<[string, unknown]>([
    [
      "an identification result",
      { selectionId: selected.selectionId, keyAlgorithm: "RSA", expiresOn: "2030-01-01", label: "A1" },
    ],
    ["an extra member", { ...selected, certificateSha256: "0".repeat(64) }],
    ["trailing bytes", { ...selected, certificateDerB64: btoa("\x30\x03\x02\x01\x01\x00") }],
    ["a chain element that is no DER", { ...selected, chainDerB64: ["AAAAAAAA"] }],
    ["a chain that is too long", { ...selected, chainDerB64: Array(11).fill(DER) }],
  ])("refuses %s and hands nothing over", async (_, result) => {
    const lab = laboratory();
    render(lab.view());
    await toSelecting(lab);
    await answer(lab, result);
    expect(shown()).toContain("não é válida");
    expect(lab.submit).not.toHaveBeenCalled();
    expect(lab.listeners.size).toBe(0);
  });

  it("posts nothing for a malformed authorization", async () => {
    const lab = laboratory({ authorization: "not-a-token" });
    render(lab.view());
    await toSelecting(lab);
    expect(lab.posted.map((p) => p.message.operation)).toEqual(["detect"]);
    expect(shown()).toContain("Nenhum certificado foi enviado");
  });

  it("reports a refusal on the computer", async () => {
    const lab = laboratory();
    render(lab.view());
    await toSelecting(lab);
    const { result: _, ...envelope } = reply(lab.last().message.requestId, "selectCertificate", null);
    await act(async () =>
      lab.emit({ ...envelope, success: false, error: { code: "CONSENT_DECLINED", message: "x", retryable: false } }),
    );
    await flush();
    expect(shown()).toContain("recusada ou fechada");
    expect(lab.submit).not.toHaveBeenCalled();
  });

  it("gives up on the deadline or on cancel, and a late reply changes nothing", async () => {
    const lab = laboratory();
    render(lab.view());
    await toSelecting(lab);
    const late = reply(lab.last().message.requestId, "selectCertificate", selected);
    await wait(SELECT_TIMEOUT_MS);
    expect(shown()).toContain("Sem resposta");
    await act(async () => lab.emit(late));
    fireEvent.click(button("Selecionar certificado"));
    await flush();
    fireEvent.click(button("Cancelar espera"));
    await flush();
    expect(shown()).toContain("Espera cancelada");
    expect(button("Selecionar certificado")).toHaveFocus();
    expect(lab.submit).not.toHaveBeenCalled();
    expect(lab.listeners.size).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each<[string, () => Promise<"accepted" | "refused">]>([
    ["fails", () => Promise.reject(new Error("synthetic"))],
    ["never answers", () => new Promise(() => {})],
  ])("leaves the result uncertain when the hand over %s, without sending again", async (_, submit) => {
    const spy = vi.fn(submit);
    const lab = laboratory({ submit: spy });
    render(lab.view());
    await toSelecting(lab);
    await answer(lab);
    await wait(HUB_TIMEOUT_MS);
    expect(shown()).toContain("Não sabemos");
    fireEvent.click(button("Selecionar certificado"));
    await flush();
    expect(lab.authorize).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("allows a new, explicit selection after a definite refusal, one at a time", async () => {
    const lab = laboratory({ submit: async () => "refused" });
    render(lab.view());
    await toSelecting(lab);
    fireEvent.click(button("Selecionar certificado"));
    expect(lab.authorize).toHaveBeenCalledTimes(1);
    await answer(lab);
    expect(shown()).toContain("não foi aceito");
    fireEvent.click(button("Selecionar certificado"));
    await flush();
    expect(lab.authorize).toHaveBeenCalledTimes(2);
  });

  it("removes its listener and aborts on request change and unmount", async () => {
    const lab = laboratory();
    const rendered = render(lab.view());
    await toSelecting(lab);
    rendered.rerender(lab.view(row({ id: "0190a000-0000-7000-8000-0000000000dd" })));
    // Only the connection check of the new request is listening.
    expect(lab.listeners.size).toBe(1);
    await toSelecting(lab);
    rendered.unmount();
    expect(lab.listeners.size).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(lab.submit).not.toHaveBeenCalled();
  });

  it.each<[string, (lab: Lab) => void]>([
    [
      "inside a frame",
      (lab) => {
        lab.target.top = {};
      },
    ],
    [
      "off HTTPS",
      (lab) => {
        lab.target.location.origin = "http://a.test";
      },
    ],
    [
      "on another origin",
      (lab) => {
        lab.target.location.origin = "https://x.test";
      },
    ],
    [
      "with a Console on the same host",
      () => {
        shared.urls.console = `${ORIGIN}/console`;
      },
    ],
  ])("stays inert %s", (_, arrange) => {
    const lab = laboratory();
    arrange(lab);
    render(lab.view());
    expect(screen.queryByRole("button", { name: "Verificar conexão" })).toBeNull();
    expect(lab.posted).toHaveLength(0);
  });

  it("issues nothing until the service confirms the request is clear", async () => {
    let confirm: (state: Recovered) => void = () => {};
    const recover = vi.fn<Recover>(
      () =>
        new Promise((done) => {
          confirm = done;
        }),
    );
    const lab = laboratory({}, recover);
    render(lab.view());
    expect(recover).toHaveBeenCalledWith(row().id, expect.any(AbortSignal));
    expect(shown()).toContain("Consultando");
    await toSelecting(lab);
    expect(lab.authorize).not.toHaveBeenCalled();
    await act(async () => confirm("clear"));
    fireEvent.click(button("Selecionar certificado"));
    await flush();
    expect(lab.authorize).toHaveBeenCalledTimes(1);
  });

  it("announces no method as unavailable where a certificate can be selected, and puts the action first", () => {
    const lab = laboratory();
    render(lab.view());
    expect(screen.queryByText("Indisponível")).toBeNull();
    expect(screen.queryByText(/ainda não estão disponíveis/)).toBeNull();
    expect(screen.getByText(/selecione o seu certificado/)).toBeInTheDocument();
    const check = button("Verificar conexão");
    const cancelling = button("Cancelar este pedido");
    expect(check.compareDocumentPosition(cancelling) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("keeps the keyboard on the next control when the pressed one goes away", async () => {
    const lab = laboratory({ submit: async () => "accepted" });
    const start = vi.fn<NonNullable<LabSelectionDependencies["start"]>>(async () => "started");
    const withdraw = vi.fn(async () => "clear" as const);
    render(
      <LabSigningSelection.Provider value={{ window: lab.target, authorize: lab.authorize, start, withdraw }}>
        <Show request={row()} timeline={[]} />
      </LabSigningSelection.Provider>,
    );
    await toSelecting(lab);
    await answer(lab);
    expect(document.activeElement).toBe(button("Revisar e assinar"));
    // A key still held from the previous step presses nothing on the control that received the focus.
    expect(fireEvent.keyDown(button("Revisar e assinar"), { key: "Enter", repeat: true })).toBe(false);
    expect(fireEvent.keyDown(button("Revisar e assinar"), { key: "Enter" })).toBe(true);
    fireEvent.click(button("Trocar certificado"));
    await flush();
    expect(document.activeElement).toBe(button("Selecionar certificado"));
  });

  it("keeps an accepted selection closed", async () => {
    const lab = laboratory({}, async () => "accepted");
    render(lab.view());
    await detect(lab);
    expect(shown()).toContain("Nada foi assinado");
    expect(screen.queryByRole("button", { name: "Selecionar certificado" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Consultar novamente" })).toBeNull();
    expect(lab.authorize).not.toHaveBeenCalled();
  });

  it.each<[string, Recover]>([
    ["is pending", async () => "uncertain"],
    ["is a strange value", async () => "done" as unknown as Recovered],
    ["fails", () => Promise.reject(new Error("synthetic"))],
    ["never arrives", () => new Promise(() => {})],
  ])("stays blocked when the answer %s, until a later query says clear", async (_, first) => {
    const recover = vi.fn<Recover>(async () => "clear").mockImplementationOnce(first);
    const lab = laboratory({}, recover);
    render(lab.view());
    await detect(lab);
    await wait(HUB_TIMEOUT_MS);
    expect(shown()).toContain("Não sabemos");
    fireEvent.click(button("Selecionar certificado"));
    await flush();
    expect(lab.authorize).not.toHaveBeenCalled();
    fireEvent.click(button("Consultar novamente"));
    await flush();
    expect(shown()).toBe("");
    fireEvent.click(button("Selecionar certificado"));
    await flush();
    expect(lab.authorize).toHaveBeenCalledTimes(1);
  });

  it("learns after an uncertain hand over that it was accepted, without sending again", async () => {
    const submit = vi.fn<SelectionGrant["submit"]>(() => Promise.reject(new Error("synthetic")));
    const recover = vi.fn<Recover>(async () => "accepted").mockImplementationOnce(async () => "clear");
    const lab = laboratory({ submit }, recover);
    render(lab.view());
    await toSelecting(lab);
    await answer(lab);
    expect(shown()).toContain("Não sabemos");
    fireEvent.click(button("Consultar novamente"));
    await flush();
    expect(shown()).toContain("Nada foi assinado");
    expect(submit).toHaveBeenCalledTimes(1);
    expect(lab.authorize).toHaveBeenCalledTimes(1);
  });

  it("ignores the answer about a request that was left", async () => {
    const pending: { signal: AbortSignal; confirm: (state: Recovered) => void }[] = [];
    const recover = vi.fn<Recover>(
      (_, signal) =>
        new Promise((confirm) => {
          pending.push({ signal, confirm });
        }),
    );
    const lab = laboratory({}, recover);
    const rendered = render(lab.view());
    const other = "0190a000-0000-7000-8000-0000000000dd";
    rendered.rerender(lab.view(row({ id: other })));
    expect(pending[0]?.signal.aborted).toBe(true);
    expect(recover).toHaveBeenLastCalledWith(other, expect.any(AbortSignal));
    await act(async () => pending[0]?.confirm("accepted"));
    expect(shown()).toContain("Consultando");
    rendered.unmount();
    expect(pending[1]?.signal.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("posts nothing when the authorization arrives after cancel", async () => {
    let issue: (grant: SelectionGrant) => void = () => {};
    const lab = laboratory();
    lab.authorize.mockImplementationOnce(
      () =>
        new Promise((done) => {
          issue = done;
        }),
    );
    render(lab.view());
    await toSelecting(lab);
    fireEvent.click(button("Cancelar espera"));
    await act(async () => issue({ authorization: JWS, submit: lab.submit }));
    await flush();
    expect(lab.posted.map((p) => p.message.operation)).toEqual(["detect"]);
    expect(shown()).toContain("Espera cancelada");
  });

  it("is provided by no production source", () => {
    const sources = import.meta.glob<string>("../../resources/js/**/*.{ts,tsx}", {
      query: "?raw",
      import: "default",
      eager: true,
    });
    expect(Object.values(sources).filter((code) => /<LabSigningSelection\b/.test(code))).toEqual([]);
  });
});

describe("withdrawal by the signer", () => {
  type Withdraw = NonNullable<LabSelectionDependencies["withdraw"]>;
  const open = async (withdraw: Withdraw, request = row()) => {
    const lab = laboratory({}, async () => "accepted");
    render(
      <LabSigningSelection.Provider
        value={{ window: lab.target, authorize: lab.authorize, recover: async () => "accepted", withdraw }}
      >
        <Show request={request} timeline={[]} />
      </LabSigningSelection.Provider>,
    );
    await flush();
    return lab;
  };

  it("lets a reloaded page withdraw the selection and select again", async () => {
    const withdraw = vi.fn<Withdraw>(async () => "clear");
    const lab = await open(withdraw);
    expect(withdraw).not.toHaveBeenCalled();
    fireEvent.click(button("Trocar certificado"));
    await flush();
    expect(withdraw).toHaveBeenCalledWith(row().id, expect.any(AbortSignal));
    expect(screen.queryByRole("button", { name: "Trocar certificado" })).toBeNull();
    await toSelecting(lab);
    expect(lab.authorize).toHaveBeenCalledTimes(1);
    await answer(lab);
    expect(lab.submit).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["an attempt is under way", async () => "refused" as const, "tentativa ainda não encerrada"],
    ["the answer is lost", async () => Promise.reject(new Error("lost")), "Não sabemos se a seleção foi retirada"],
  ])("keeps the selection closed when %s", async (_, outcome, message) => {
    await open(outcome);
    fireEvent.click(button("Trocar certificado"));
    await flush();
    expect(screen.getByTestId("withdrawal-result").textContent).toContain(message);
    expect(button("Trocar certificado")).toBeTruthy();
  });

  it("asks once while the answer is pending", async () => {
    const withdraw = vi.fn<Withdraw>(() => new Promise(() => {}));
    await open(withdraw);
    fireEvent.click(button("Trocar certificado"));
    fireEvent.click(button("Trocar certificado"));
    await flush();
    expect(withdraw).toHaveBeenCalledTimes(1);
  });

  it.each(["failed", "cancelled", "expired"])("offers the selection again after a %s attempt", async (attempt) => {
    await open(
      vi.fn<Withdraw>(async () => "clear"),
      row({ attempt, attemptId: "0190a000-0000-7000-8000-0000000000ab" }),
    );
    expect(button("Trocar certificado")).toBeTruthy();
  });
});

describe("preparation after the selection", () => {
  const withStart = (start: NonNullable<LabSelectionDependencies["start"]>) => {
    const lab = laboratory();
    const view = (
      <LabSigningSelection.Provider value={{ window: lab.target, authorize: lab.authorize, start }}>
        <Show request={row()} timeline={[]} />
      </LabSigningSelection.Provider>
    );
    return { ...lab, view: () => view };
  };

  it("sends the accepted certificate once, only when asked", async () => {
    const start = vi.fn<NonNullable<LabSelectionDependencies["start"]>>(async () => "started");
    const lab = withStart(start);
    render(lab.view());
    await toSelecting(lab);
    await answer(lab);
    expect(start).not.toHaveBeenCalled();
    fireEvent.click(button("Revisar e assinar"));
    await flush();
    expect(start).toHaveBeenCalledTimes(1);
    expect(start.mock.calls[0]?.slice(0, 2)).toStrictEqual([row().id, { certificateDerB64: DER, chainDerB64: [DER] }]);
    expect(screen.getByTestId("start-result").textContent).toContain("Nada foi assinado");
    expect(screen.queryByRole("button", { name: "Revisar e assinar" })).toBeNull();
  });

  it("lets the start be asked again only when the answer was lost", async () => {
    const start = vi
      .fn<NonNullable<LabSelectionDependencies["start"]>>()
      .mockRejectedValueOnce(new Error("lost"))
      .mockResolvedValueOnce("refused");
    const lab = withStart(start);
    render(lab.view());
    await toSelecting(lab);
    await answer(lab);
    fireEvent.click(button("Revisar e assinar"));
    await flush();
    expect(screen.getByTestId("start-result").textContent).toContain("tentar de novo");
    fireEvent.click(button("Revisar e assinar"));
    await flush();
    expect(screen.getByTestId("start-result").textContent).toContain("recusada");
    expect(start).toHaveBeenCalledTimes(2);
  });

  it("says it cannot prepare when the certificate was received in another visit", async () => {
    const lab = laboratory({}, async () => "accepted");
    render(
      <LabSigningSelection.Provider
        value={{ window: lab.target, authorize: lab.authorize, recover: async () => "accepted", start: vi.fn() }}
      >
        <Show request={row()} timeline={[]} />
      </LabSigningSelection.Provider>,
    );
    await flush();
    expect(screen.queryByRole("button", { name: "Revisar e assinar" })).toBeNull();
    expect(screen.getByText(/não é guardado por esta página/)).toBeDefined();
  });
});

describe("signature of an attempt with consent", () => {
  const ATTEMPT = "0190a000-0000-7000-8000-0000000000bb";
  const inputs = {
    attemptId: ATTEMPT,
    signedAttributesDigestB64: `${"A".repeat(43)}=`,
    digestAlgorithm: "SHA-256",
    signatureAlgorithm: "RSA_PKCS1_V1_5",
    certificateSha256: "a".repeat(64),
    authorization: JWS,
  };
  const signature = {
    certificateSha256: inputs.certificateSha256,
    signatureAlgorithm: inputs.signatureAlgorithm,
    signatureB64: btoa("s".repeat(256)),
  };
  const result = { attemptId: ATTEMPT, ...signature };
  const said = () => screen.getByTestId("sign-result").textContent;

  function panel(over: Partial<NonNullable<LabSelectionDependencies["signing"]>> = {}) {
    const page = fakeWindow();
    const issue = vi.fn(async () => inputs);
    const submit = vi.fn(async (): Promise<"received" | "refused"> => "received");
    const onReceived = vi.fn();
    const signing = { issue, submit, ...over };
    render(<SignPanel window={page.target} signing={signing} attemptId={ATTEMPT} onReceived={onReceived} />);
    const last = () => page.posted.at(-1)?.message ?? { requestId: "", operation: "", payload: null };
    const answerWith = async (body: unknown) => {
      await act(async () => page.emit(reply(last().requestId, "signHash", body)));
      await flush();
    };
    return { ...page, signing, issue, submit, onReceived, last, answerWith };
  }

  it("asks one authorization, asks the application and hands the signature over once", async () => {
    const log = vi.spyOn(console, "log");
    const lab = panel();
    expect(lab.posted).toHaveLength(0);
    fireEvent.click(button("Assinar"));
    await flush();
    expect(lab.posted.map((p) => p.target)).toEqual([ORIGIN]);
    expect(lab.last()).toMatchObject({ operation: "signHash", payload: inputs });
    await lab.answerWith(result);
    expect(lab.submit).toHaveBeenCalledWith(ATTEMPT, signature, expect.any(AbortSignal));
    expect(said()).toContain("ainda não está assinado");
    expect(screen.queryByRole("button")).toBeNull();
    expect(lab.onReceived).toHaveBeenCalledTimes(1);
    expect(log).not.toHaveBeenCalled();
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it.each([
    ["another attempt", { attemptId: "0190a000-0000-7000-8000-0000000000cc" }],
    ["another certificate", { certificateSha256: "b".repeat(64) }],
    ["bytes that are no signature", { signatureB64: "AAAA" }],
    ["an extra member", { extra: true }],
  ])("sends nothing for an answer about %s", async (_, change) => {
    const lab = panel();
    fireEvent.click(button("Assinar"));
    await flush();
    await lab.answerWith({ ...result, ...change });
    expect(lab.submit).not.toHaveBeenCalled();
    expect(said()).toContain("não é válida");
  });

  it("sends the signature in hand again, without a new one", async () => {
    const submit = vi
      .fn<NonNullable<LabSelectionDependencies["signing"]>["submit"]>()
      .mockRejectedValueOnce(new Error("lost"))
      .mockResolvedValueOnce("received");
    const lab = panel({ submit });
    fireEvent.click(button("Assinar"));
    await flush();
    await lab.answerWith(result);
    fireEvent.click(button("Enviar novamente"));
    await flush();
    expect(lab.issue).toHaveBeenCalledTimes(1);
    expect(lab.posted).toHaveLength(1);
    expect(submit).toHaveBeenCalledTimes(2);
  });

  it("asks nothing of the application without an authorization", async () => {
    const lab = panel({ issue: vi.fn(async () => null) });
    fireEvent.click(button("Assinar"));
    await flush();
    expect(lab.posted).toHaveLength(0);
    expect(said()).toContain("recusou");
  });

  it("gives up on an application that never answers", async () => {
    const lab = panel();
    fireEvent.click(button("Assinar"));
    await flush();
    await wait(SIGN_TIMEOUT_MS);
    expect(said()).toContain("Sem resposta");
    expect(lab.submit).not.toHaveBeenCalled();
    expect(lab.listeners.size).toBe(0);
  });
});
