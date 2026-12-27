// @vitest-environment-options {"url": "https://app.example.test/"}
// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

import { act, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SignatureRow } from "@/documents/types";
import type { SharedProps } from "@/lib/types";

const ID = "0190a000-0000-7000-8000-0000000000aa";
const ATTEMPT = "0190a000-0000-7000-8000-0000000000ab";
let fresh: Partial<SignatureRow> = {};
let signedOut = false;
const openPage = vi.fn();
const visit = vi.fn();

vi.mock("@inertiajs/react", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@inertiajs/react")>()),
  usePage: () => ({ props: shared, url: "/assinaturas" }),
  Head: () => null,
  router: {
    visit,
    post: () => {},
    get: () => {},
    reload: (options?: { onSuccess?: (page: unknown) => void }) =>
      options?.onSuccess?.({ props: signedOut ? {} : { request: { ...request, ...fresh } } }),
  },
}));
vi.mock("@/documents/pdf-viewer", () => ({ PdfViewer: () => <div /> }));
vi.mock("@/lib/navigate", () => ({ openPage }));
vi.mock("@/signatures/selection-flow", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/signatures/selection-flow")>()),
  LabSelectionPanel: ({ onStarted }: { onStarted: () => void }) => (
    <button type="button" onClick={onStarted}>
      started
    </button>
  ),
  SignPanel: ({ onReceived }: { onReceived: () => void }) => (
    <button type="button" onClick={onReceived}>
      received
    </button>
  ),
}));

const { default: Show } = await import("@/pages/app/signatures/show");
const { LabSigningSelection } = await import("@/signatures/selection-flow");

const shared = {
  surface: "app",
  basePath: "",
  development: true,
  urls: { app: "https://app.example.test", console: "https://console.example.test" },
  auth: { user: { name: "Pessoa Sintética", email: "pessoa@example.test" } },
  workspace: { name: "Espaço pessoal", kind: "personal" },
  flash: { status: null },
} as unknown as SharedProps;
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
const lab = { window, authorize: vi.fn(), signing: { issue: vi.fn(), submit: vi.fn() } };
const show = (row: Partial<SignatureRow> = {}) =>
  render(
    <LabSigningSelection.Provider value={lab}>
      <Show request={{ ...request, ...row }} timeline={[]} />
    </LabSigningSelection.Provider>,
  );
const click = (name: string) => act(async () => void fireEvent.click(screen.getByRole("button", { name })));

beforeEach(() => {
  fresh = {};
  signedOut = false;
  openPage.mockClear();
  visit.mockClear();
});

describe("the journey between the steps", () => {
  it("opens the consent after the click that prepared the signature", async () => {
    fresh = { attempt: "awaiting_consent", attemptId: ATTEMPT };
    show();
    await click("started");
    expect(openPage).toHaveBeenCalledExactlyOnceWith(`/consent/${ATTEMPT}`);
  });

  it("stays where no attempt awaits the consent", async () => {
    show();
    await click("started");
    expect(openPage).not.toHaveBeenCalled();
  });

  it("does nothing where the session ended while preparing", async () => {
    signedOut = true;
    show();
    await click("started");
    expect(openPage).not.toHaveBeenCalled();
  });

  it("never moves a visit that only shows an attempt awaiting the consent", () => {
    show({ attempt: "awaiting_consent", attemptId: ATTEMPT });
    expect(openPage).not.toHaveBeenCalled();
  });

  it("goes to the result once the signature is received", async () => {
    show({ attempt: "awaiting_signature", attemptId: ATTEMPT });
    await click("received");
    expect(visit).toHaveBeenCalledExactlyOnceWith(`/assinaturas/${ID}/resultado`);
  });
});
