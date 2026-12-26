// SPDX-License-Identifier: GPL-3.0-or-later
// What a person reads (plan P3 D3, ADR-0019): actionable, in Portuguese, never an identifier, a certificate, a key or
// host text; a success only when the worker confirmed it; and a removal never described as undoing a signature that was
// already made or delivered.
import { describe, expect, it } from "vitest";
import type { CheckResult, ListResult, RevokeResult } from "../../src/lib/manager";
import {
  approveNotice,
  checkView,
  codeText,
  hostNotice,
  originProblemText,
  REMOVAL_EXPLANATION,
  revokeNotice,
  siteRows,
  watchSiteAccess,
} from "../../src/lib/options-view";
import type { OriginProblem } from "../../src/lib/origin";
import { INSTANCE_A, SITE_A } from "./site-fakes";

const everything = (value: unknown): string => JSON.stringify(value);
const version = {
  applicationVersion: "0.1.0",
  supportedProtocolVersions: [1, 2],
  capabilities: [],
  platform: "windows-x64",
};

describe("the state of the SignPort Desktop", () => {
  it("says it is checking before it knows", () => {
    expect(hostNotice(null)).toMatchObject({ tone: "info", title: "Verificando o SignPort Desktop…" });
  });

  it("says it is available, with the version of the application and nothing about protocols or platform", () => {
    const notice = hostNotice({ ok: true, value: version });
    expect(notice).toMatchObject({ tone: "ok", title: "O SignPort Desktop está instalado e disponível" });
    expect(everything(notice)).toContain("0.1.0");
    expect(everything(notice)).not.toMatch(/windows|protocol|capabil/i);
  });

  it("says an older application cannot manage sites and what to do", () => {
    const notice = hostNotice({ ok: true, value: { ...version, supportedProtocolVersions: [1] } });
    expect(notice.tone).toBe("warn");
    expect(everything(notice)).toContain("Atualize o aplicativo");
  });

  it.each([
    "HOST_MISSING",
    "ORIGIN_DENIED",
    "VERSION_UNSUPPORTED",
    "TIMEOUT",
    "NATIVE_DISCONNECTED",
    "INVALID_MESSAGE",
  ])("explains %s as something to do, not as a code", (code) => {
    const notice = hostNotice({ ok: false, code });
    expect(notice.tone).toBe("error");
    expect(everything(notice)).not.toContain(code);
    expect(notice.detail[0]).toBe(codeText(code));
    expect(codeText(code).length).toBeGreaterThan(20);
  });

  it("gives an unknown code a generic sentence, never the code or host text", () => {
    expect(codeText("SOMETHING_NEW")).toBe("Não foi possível concluir. Tente de novo.");
  });
});

describe("what is said about an origin", () => {
  const trusted = (extra: Partial<Extract<CheckResult, { ok: true }>> = {}): CheckResult => ({
    ok: true,
    trusted: true,
    approved: false,
    permission: false,
    approvalRemoved: false,
    ...extra,
  });

  it("offers to allow access only for a site that the host trusts and that is not connected", () => {
    expect(checkView(trusted(), SITE_A)).toMatchObject({ tone: "info", canAllow: true, canRemove: true });
    expect(checkView(trusted({ approved: true, permission: true }), SITE_A)).toMatchObject({
      tone: "ok",
      title: "Este site já está conectado",
      canAllow: false,
      canRemove: true,
    });
  });

  it("offers to allow again a site that is approved but lost its permission", () => {
    expect(checkView(trusted({ approved: true, permission: false }), SITE_A).canAllow).toBe(true);
  });

  it("does not offer anything for a site that the host does not trust, and says that it is the operator who enrolls", () => {
    const view = checkView(
      { ok: true, trusted: false, approved: false, permission: false, approvalRemoved: false },
      SITE_A,
    );
    expect(view).toMatchObject({ tone: "warn", canAllow: false, canRemove: false });
    expect(everything(view)).toContain("quem administra o SignPort");
    expect(everything(view)).not.toMatch(/trust add|add-key|migrate|recover/);
  });

  it("tells a person that a connection was undone because the application no longer recognises the site", () => {
    const view = checkView(
      { ok: true, trusted: false, approved: false, permission: false, approvalRemoved: true },
      SITE_A,
    );
    expect(everything(view)).toContain("foi desfeita");
  });

  it("never shows an instance, a certificate, a key or a thumbprint", () => {
    const text = everything([
      checkView(trusted({ approved: true, permission: true }), SITE_A),
      approveNotice({ ok: true }, SITE_A),
      revokeNotice({ ok: true, local: "revoked", native: "removed" }),
      hostNotice({ ok: true, value: version }),
    ]);
    expect(text).not.toContain(INSTANCE_A);
    expect(text).not.toMatch(/instance|thumbprint|certificad|chave|fingerprint/i);
  });

  it("explains a refused origin with what to type", () => {
    expect(
      checkView(
        { ok: false, code: "ORIGIN_INVALID", source: "extension", problem: "not-canonical", suggestion: SITE_A },
        "x",
      ).detail,
    ).toEqual([`Escreva o endereço exatamente assim: ${SITE_A}`]);
  });
});

describe("every origin problem has a sentence", () => {
  const problems: OriginProblem[] = [
    "empty",
    "too-long",
    "not-a-url",
    "not-https",
    "wildcard",
    "credentials",
    "path",
    "not-canonical",
    "non-ascii",
    "ip-address",
    "loopback",
    "invalid-port",
  ];
  it.each(problems)("%s", (problem) => {
    const text = originProblemText(problem, "https://x.example");
    expect(text.length).toBeGreaterThan(10);
    expect(text).not.toContain(problem);
  });
});

describe("approval", () => {
  it("says connected only for a confirmed approval", () => {
    expect(approveNotice({ ok: true }, SITE_A)).toMatchObject({ tone: "ok", title: "Site conectado" });
    for (const code of [
      "PERMISSION_MISSING",
      "INSTANCE_UNTRUSTED",
      "SCRIPT",
      "STORAGE",
      "HOST_MISSING",
      "LIMIT",
      "BUSY",
    ]) {
      const notice = approveNotice({ ok: false, code, source: "extension" }, SITE_A);
      expect(notice, code).toMatchObject({ tone: "error", title: "O site não foi conectado" });
      expect(notice.title, code).not.toBe("Site conectado"); // no success sentence
    }
  });

  it("does not promise a signature: it says nothing is signed without the person's confirmation", () => {
    expect(everything(approveNotice({ ok: true }, SITE_A))).toContain(
      "Nenhuma assinatura é feita sem a sua confirmação",
    );
  });
});

describe("removal and its guarantee (ADR-0019)", () => {
  const text = REMOVAL_EXPLANATION.join(" ");

  it("says that it concerns the next operations, that what was delivered is not undone, and when an operation in progress is stopped", () => {
    expect(text).toContain("próximas operações");
    expect(text).toContain("Assinaturas que já foram feitas ou entregues não são desfeitas");
    expect(text).toContain("antes de o resultado ser liberado");
    expect(text).toContain("Nada é removido sem essa confirmação");
  });

  it("never says that a removal cancels or revokes signatures", () => {
    for (const result of [
      { ok: true, local: "revoked", native: "removed" },
      { ok: true, local: "revoked", native: "declined", nativeCode: "CONSENT_DECLINED" },
      { ok: true, local: "revoked", native: "unreachable", nativeCode: "HOST_MISSING" },
      { ok: true, local: "partial", native: "failed" },
    ] satisfies RevokeResult[]) {
      expect(everything(revokeNotice(result)), result.native).not.toMatch(/cancel|revog|desfaz/i);
    }
    expect(text).not.toMatch(/cancela|revoga as/i);
  });

  it("says the native record remains whenever the host did not remove it", () => {
    for (const native of ["declined", "changed", "unreachable", "unsupported", "failed"] as const) {
      const notice = revokeNotice({ ok: true, local: "revoked", native });
      expect(notice.tone, native).toBe("warn");
      expect(everything(notice), native).toContain("continua");
    }
  });

  it("says removed only when the host confirmed it", () => {
    expect(revokeNotice({ ok: true, local: "revoked", native: "removed" }).title).toBe(
      "Site desconectado e removido do SignPort Desktop",
    );
    for (const native of ["declined", "changed", "unreachable", "unsupported", "failed", "absent"] as const) {
      expect(revokeNotice({ ok: true, local: "revoked", native }).title, native).not.toContain("e removido");
    }
  });

  it("says when the browser did not confirm the removal of the access", () => {
    const notice = revokeNotice({ ok: true, local: "partial", native: "removed" });
    expect(notice.tone).toBe("warn");
    expect(notice.detail[0]).toContain("confira");
  });

  it("explains a refusal", () => {
    expect(revokeNotice({ ok: false, code: "BUSY", source: "extension" })).toMatchObject({ tone: "error" });
  });
});

describe("the list of sites", () => {
  it("lists a connected site as connected and a site without its permission as suspended", () => {
    const list: ListResult = {
      ok: true,
      rejected: 0,
      sites: [
        { origin: SITE_A, approvedAt: "2026-12-19T12:00:00.000Z", permission: true, registered: true },
        {
          origin: "https://b.example.invalid",
          approvedAt: "2026-12-19T12:00:00.000Z",
          permission: false,
          registered: true,
        },
        {
          origin: "https://c.example.invalid",
          approvedAt: "2026-12-19T12:00:00.000Z",
          permission: true,
          registered: false,
        },
      ],
    };
    const { rows, notice } = siteRows(list);
    expect(rows.map((row) => [row.origin, row.state, row.tone])).toEqual([
      [SITE_A, "Conectado", "ok"],
      ["https://b.example.invalid", "Acesso suspenso: reconecte o site", "warn"],
      ["https://c.example.invalid", "Acesso suspenso: reconecte o site", "warn"],
    ]);
    expect(notice).toBeNull();
  });

  it("warns when invalid entries were ignored, and shows an error when the list cannot be read", () => {
    expect(siteRows({ ok: true, sites: [], rejected: 2 }).notice?.tone).toBe("warn");
    const failed = siteRows({ ok: false, code: "STORAGE", source: "extension" });
    expect(failed.rows).toEqual([]);
    expect(failed.notice).toMatchObject({ tone: "error" });
  });
});

describe("an open options page follows access changed outside it", () => {
  it("reads the list again when site access is removed or granted", () => {
    const heard: Record<string, Array<() => void>> = { added: [], removed: [] };
    const event = (name: "added" | "removed") => ({
      addListener: (listener: () => void) => heard[name]?.push(listener),
    });
    let refreshed = 0;
    watchSiteAccess({ onAdded: event("added"), onRemoved: event("removed") }, () => {
      refreshed += 1;
    });
    expect(refreshed).toBe(0);
    for (const listener of heard.removed ?? []) listener();
    expect(refreshed).toBe(1);
    for (const listener of heard.added ?? []) listener();
    expect(refreshed).toBe(2);
  });
});
