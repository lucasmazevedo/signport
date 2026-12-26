// SPDX-License-Identifier: GPL-3.0-or-later
// The page where a person connects and disconnects sites. It asks the service worker for everything except the one
// thing only a click can do: ask the browser for access to ONE origin. Text is always set as text, never as HTML.

import { browser } from "wxt/browser";
import { ALLOW_LOCALHOST } from "../../lib/config";
import type { ApproveResult, CheckResult, ListResult, Refusal, RevokeResult } from "../../lib/manager";
import {
  approveNotice,
  checkView,
  hostNotice,
  type Notice,
  originProblemText,
  REMOVAL_EXPLANATION,
  revokeNotice,
  siteRows,
  watchSiteAccess,
} from "../../lib/options-view";
import { parseOrigin } from "../../lib/origin";
import type { Outcome, VersionResult } from "../../lib/protocol";

const policy = { allowLocalhost: ALLOW_LOCALHOST };

function element<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (found === null) throw new Error(`missing element ${id}`);
  return found as T;
}

const NO_ANSWER: Refusal = { ok: false, code: "NATIVE_DISCONNECTED", source: "extension" };

/**
 * One request to the worker. What does not look like an answer (the worker was restarted, or did not reply) is a
 * fixed local failure, never raw text and never a crash of this page.
 */
async function ask<T extends { ok: boolean }>(message: object): Promise<T | Refusal> {
  try {
    const answer: unknown = await browser.runtime.sendMessage(message);
    const shaped =
      typeof answer === "object" && answer !== null && typeof (answer as { ok?: unknown }).ok === "boolean";
    return shaped ? (answer as T) : NO_ANSWER;
  } catch {
    return NO_ANSWER;
  }
}

function paragraph(text: string): HTMLParagraphElement {
  const p = document.createElement("p");
  p.textContent = text;
  return p;
}

function render(target: HTMLElement, notice: Notice | null): void {
  target.replaceChildren();
  target.removeAttribute("aria-busy");
  target.className = notice === null ? "" : `notice tone-${notice.tone}`;
  if (notice === null) return;
  const title = document.createElement("strong");
  title.textContent = notice.title;
  target.append(title, ...notice.detail.map(paragraph));
}

function busy(button: HTMLButtonElement, on: boolean): void {
  button.disabled = on;
  button.setAttribute("aria-busy", String(on));
}

// ---- 1. host ------------------------------------------------------------------------------------------------

async function showHost(): Promise<void> {
  const target = element("host");
  target.setAttribute("aria-busy", "true");
  render(target, hostNotice(null));
  target.setAttribute("aria-busy", "true");
  render(target, hostNotice(await ask<Outcome<VersionResult>>({ type: "host" })));
}

// ---- 2. connect ----------------------------------------------------------------------------------------------

/** The origin that was last verified and what is true of it: the buttons act on that, never on what is typed now. */
let verified: { origin: string; pattern: string; permissionHeld: boolean } | null = null;

function showButtons(allow: boolean, remove: boolean): void {
  element("allow").hidden = !allow;
  element("remove").hidden = !remove;
}

async function verify(): Promise<void> {
  const input = element<HTMLInputElement>("origin");
  const result = element("check-result");
  const parsed = parseOrigin(input.value, policy);
  verified = null;
  showButtons(false, false);
  if (!parsed.ok) {
    render(result, {
      tone: "error",
      title: "Endereço inválido",
      detail: [originProblemText(parsed.problem, parsed.suggestion)],
    });
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }
  input.removeAttribute("aria-invalid");
  const button = element<HTMLButtonElement>("check");
  busy(button, true);
  render(result, { tone: "info", title: "Verificando…", detail: ["Consultando o SignPort Desktop."] });
  result.setAttribute("aria-busy", "true");
  const answer = await ask<CheckResult>({ type: "check", origin: parsed.origin });
  busy(button, false);
  const view = checkView(answer, parsed.origin);
  render(result, view);
  if (answer.ok) {
    verified = { origin: parsed.origin, pattern: parsed.pattern, permissionHeld: answer.permission };
    showButtons(view.canAllow, view.canRemove);
    await showSites();
  }
}

async function allow(): Promise<void> {
  if (verified === null) return;
  const { origin, pattern, permissionHeld } = verified;
  const result = element("check-result");
  const button = element<HTMLButtonElement>("allow");
  busy(button, true);
  // The very first thing that happens in this click: only a user gesture can ask the browser for access.
  let granted = false;
  try {
    granted = await browser.permissions.request({ origins: [pattern] });
  } catch {
    granted = false;
  }
  if (!granted) {
    busy(button, false);
    render(result, {
      tone: "warn",
      title: "O navegador não liberou o acesso",
      detail: ["Nada foi conectado. Você pode tentar de novo quando quiser."],
    });
    return;
  }
  const answer = await ask<ApproveResult>({ type: "approve", origin });
  busy(button, false);
  if (!answer.ok && !permissionHeld) {
    // The access exists only because of this click: give it back, so that a failed connection leaves nothing behind.
    await browser.permissions.remove({ origins: [pattern] }).catch(() => false);
  }
  render(result, approveNotice(answer, origin));
  showButtons(false, answer.ok);
  await showSites();
}

// ---- 3. sites and removal ------------------------------------------------------------------------------------

let confirming: string | null = null;
let opener: HTMLElement | null = null;

function openConfirm(origin: string, from: HTMLElement): void {
  confirming = origin;
  opener = from;
  element("confirm-origin").textContent = origin;
  element("confirm-text").replaceChildren(...REMOVAL_EXPLANATION.map(paragraph));
  element("confirm-result").replaceChildren();
  element("confirm-result").className = "";
  element("confirm").hidden = false;
  busy(element<HTMLButtonElement>("confirm-go"), false);
  element("h-confirm").focus();
}

function closeConfirm(): void {
  element("confirm").hidden = true;
  confirming = null;
  opener?.focus();
}

async function confirmRemoval(): Promise<void> {
  if (confirming === null) return;
  const origin = confirming;
  const go = element<HTMLButtonElement>("confirm-go");
  busy(go, true);
  render(element("confirm-result"), {
    tone: "info",
    title: "Aguardando a confirmação no SignPort Desktop…",
    detail: ["Uma janela do aplicativo pede a sua aprovação. Esta página espera até 2 minutos e meio."],
  });
  const answer = await ask<RevokeResult>({ type: "revoke", origin });
  render(element("confirm-result"), revokeNotice(answer));
  busy(go, false);
  go.hidden = answer.ok;
  element("confirm-cancel").textContent = "Fechar";
  if (verified?.origin === origin) showButtons(false, false);
  await showSites();
}

async function showSites(): Promise<void> {
  const list = await ask<ListResult>({ type: "list" });
  const { rows, notice } = siteRows(list);
  render(element("sites-notice"), notice);
  const ul = element("sites");
  ul.replaceChildren();
  element("sites-empty").hidden = rows.length > 0 || !list.ok;
  for (const row of rows) {
    const item = document.createElement("li");
    item.className = "site";
    const name = document.createElement("div");
    name.className = "origin";
    name.textContent = row.origin;
    const state = document.createElement("div");
    state.textContent = row.since === "" ? row.state : `${row.state} · desde ${row.since}`;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "danger";
    remove.textContent = "Desconectar e remover…";
    remove.setAttribute("aria-label", `Desconectar e remover ${row.origin}`);
    remove.addEventListener("click", () => {
      element<HTMLButtonElement>("confirm-go").hidden = false;
      element("confirm-cancel").textContent = "Cancelar";
      openConfirm(row.origin, remove);
    });
    item.append(name, state, remove);
    ul.append(item);
  }
}

element("check").addEventListener("click", () => void verify());
element("origin").addEventListener("input", () => {
  // What was verified is no longer what is typed: the actions that depend on it go away.
  verified = null;
  showButtons(false, false);
});
element("origin").addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    void verify();
  }
});
element("allow").addEventListener("click", () => void allow());
element("remove").addEventListener("click", (event) => {
  if (verified === null) return;
  element<HTMLButtonElement>("confirm-go").hidden = false;
  element("confirm-cancel").textContent = "Cancelar";
  openConfirm(verified.origin, event.currentTarget as HTMLElement);
});
element("host-refresh").addEventListener("click", () => void showHost());
element("confirm-go").addEventListener("click", () => void confirmRemoval());
element("confirm-cancel").addEventListener("click", closeConfirm);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !element("confirm").hidden) closeConfirm();
});

watchSiteAccess(browser.permissions, () => void showSites());

void Promise.all([showHost(), showSites()]).finally(() => {
  document.body.dataset.done = "true";
});
