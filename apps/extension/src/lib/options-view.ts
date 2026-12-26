// SPDX-License-Identifier: GPL-3.0-or-later
// What the options page says, as data. The page only places these texts (as text, never as HTML). Everything here
// is for a person who is not technical: no identifier, certificate, key or host text is ever shown, and a success is
// said only when the worker has confirmed it. Portuguese (pt-BR).

import type { ApproveResult, CheckResult, ListResult, NativeRemoval, Refusal, RevokeResult } from "./manager";
import type { OriginProblem } from "./origin";
import type { VersionResult } from "./protocol";

export type Tone = "ok" | "info" | "warn" | "error";

export interface Notice {
  tone: Tone;
  title: string;
  /** Short sentences, one paragraph each. */
  detail: string[];
}

/** The guarantee of ADR-0019 (G1), in the words a person needs. It is shown before a removal and after it. */
export const REMOVAL_EXPLANATION = [
  "A remoção vale para as próximas operações: o SignPort Desktop deixa de liberar assinaturas para este site.",
  "Assinaturas que já foram feitas ou entregues não são desfeitas. Uma assinatura em andamento só é impedida se a remoção ocorrer antes de o resultado ser liberado.",
  "O SignPort Desktop vai abrir uma janela própria para você confirmar a remoção. Nada é removido sem essa confirmação.",
];

const PROBLEMS: Record<OriginProblem, (suggestion?: string) => string> = {
  empty: () => "Digite o endereço do site.",
  "too-long": () => "O endereço é longo demais.",
  "not-a-url": () => "Isso não parece um endereço de site. Exemplo: https://assinatura.suaempresa.com.br",
  "not-https": () => "Use um endereço que comece com https://.",
  wildcard: () => "Não use curingas (*). Informe o endereço exato do site.",
  credentials: () => "O endereço não pode conter usuário ou senha.",
  path: () => "Informe só o endereço do site, sem caminho, parâmetros ou #.",
  "not-canonical": (suggestion) =>
    suggestion === undefined
      ? "Escreva o endereço em minúsculas, sem barra no final e sem a porta padrão."
      : `Escreva o endereço exatamente assim: ${suggestion}`,
  "non-ascii": (suggestion) =>
    suggestion === undefined
      ? "Use a forma do endereço só com letras e números simples."
      : `Use esta forma do endereço: ${suggestion}`,
  "ip-address": () => "Endereços numéricos (IP) não são aceitos. Use o nome do site.",
  loopback: () => "Endereços do próprio computador não são aceitos nesta versão da extensão.",
  "invalid-port": () => "A porta do endereço não é válida.",
  "invalid-host": () =>
    "O nome do site tem caracteres ou formato que não são aceitos. Use só letras minúsculas, números e hífens.",
};

export function originProblemText(problem: OriginProblem, suggestion?: string): string {
  return PROBLEMS[problem](suggestion);
}

/** One sentence per code: what happened and what to do. Host and browser text is never used. */
const CODES: Record<string, string> = {
  HOST_MISSING: "O SignPort Desktop não foi encontrado neste computador. Instale o aplicativo e reinicie o navegador.",
  ORIGIN_DENIED: "O SignPort Desktop não aceita esta extensão. Instale a extensão oficial ou atualize o aplicativo.",
  VERSION_UNSUPPORTED: "As versões do SignPort Desktop e da extensão são incompatíveis. Atualize os dois.",
  DRIVER_UNAVAILABLE: "Esta versão do SignPort Desktop não gerencia sites. Atualize o aplicativo.",
  NATIVE_DISCONNECTED: "A conexão com o SignPort Desktop foi interrompida. Tente de novo.",
  TIMEOUT: "O SignPort Desktop não respondeu a tempo. Tente de novo.",
  INVALID_MESSAGE: "O SignPort Desktop enviou uma resposta inesperada. Atualize o aplicativo e a extensão.",
  INTERNAL_ERROR: "Ocorreu um erro inesperado. Tente de novo.",
  RATE_LIMITED: "Já há uma operação em andamento. Aguarde e tente de novo.",
  BUSY: "Já há uma operação em andamento para este site. Aguarde e tente de novo.",
  PERMISSION_MISSING: "O navegador ainda não liberou o acesso a este site. Clique em “Permitir acesso” e aceite.",
  NOT_TRUSTED: "O SignPort Desktop ainda não reconhece este site.",
  INSTANCE_UNTRUSTED: "O SignPort Desktop não reconhece este site.",
  LIMIT: "Você já conectou o número máximo de sites. Desconecte um para continuar.",
  STORAGE: "Não foi possível guardar a configuração no navegador. Tente de novo.",
  SCRIPT: "Não foi possível concluir a conexão no navegador. Nada foi conectado. Tente de novo.",
  CONSENT_DECLINED: "A remoção não foi aprovada na janela do SignPort Desktop.",
};

export function codeText(code: string): string {
  return CODES[code] ?? "Não foi possível concluir. Tente de novo.";
}

/** The state of the SignPort Desktop, from the one-shot getVersion of the diagnostics. */
export type HostAnswer = { ok: true; value: VersionResult } | { ok: false; code: string } | null;

export function hostNotice(outcome: HostAnswer): Notice {
  if (outcome === null) return { tone: "info", title: "Verificando o SignPort Desktop…", detail: [] };
  if (!outcome.ok) {
    return { tone: "error", title: "O SignPort Desktop não está disponível", detail: [codeText(outcome.code)] };
  }
  const manages = outcome.value.supportedProtocolVersions.includes(2);
  return manages
    ? {
        tone: "ok",
        title: "O SignPort Desktop está instalado e disponível",
        detail: [`Versão do aplicativo: ${outcome.value.applicationVersion}`],
      }
    : {
        tone: "warn",
        title: "O SignPort Desktop está instalado, mas é uma versão antiga",
        detail: [
          `Versão do aplicativo: ${outcome.value.applicationVersion}`,
          "Esta versão não permite conectar nem remover sites. Atualize o aplicativo.",
        ],
      };
}

export interface CheckView extends Notice {
  /** The person may now give the browser access (a separate click, because only a click can ask for it). */
  canAllow: boolean;
  /** The host still trusts the site: it may be removed. */
  canRemove: boolean;
}

export function refusalText(refusal: Refusal): string {
  if (refusal.code === "ORIGIN_INVALID" && refusal.problem !== undefined) {
    return originProblemText(refusal.problem, refusal.suggestion);
  }
  return codeText(refusal.code);
}

export function checkView(result: CheckResult, site: string): CheckView {
  if (!result.ok) {
    return {
      tone: "error",
      title: "Não foi possível verificar o site",
      detail: [refusalText(result)],
      canAllow: false,
      canRemove: false,
    };
  }
  if (!result.trusted) {
    return {
      tone: "warn",
      title: "O SignPort Desktop ainda não reconhece este site",
      detail: [
        `${site}`,
        "A liberação de um site no SignPort Desktop é feita por quem administra o SignPort, neste computador, e não pelo navegador.",
        "Peça essa liberação e depois clique em “Verificar” de novo.",
        ...(result.approvalRemoved
          ? ["A conexão que existia foi desfeita porque o aplicativo deixou de reconhecer o site."]
          : []),
      ],
      canAllow: false,
      canRemove: false,
    };
  }
  if (result.approved && result.permission) {
    return {
      tone: "ok",
      title: "Este site já está conectado",
      detail: [site],
      canAllow: false,
      canRemove: true,
    };
  }
  return {
    tone: "info",
    title: "O SignPort Desktop reconhece este site",
    detail: [
      site,
      "Falta liberar o acesso do navegador a este site. Clique em “Permitir acesso” e aceite o pedido do navegador.",
      ...(result.approvalRemoved ? ["A conexão anterior foi desfeita porque a instalação mudou."] : []),
    ],
    canAllow: true,
    canRemove: true,
  };
}

export function approveNotice(result: ApproveResult, site: string): Notice {
  return result.ok
    ? {
        tone: "ok",
        title: "Site conectado",
        detail: [site, "O site está conectado a este navegador. Nenhuma assinatura é feita sem a sua confirmação."],
      }
    : { tone: "error", title: "O site não foi conectado", detail: [refusalText(result)] };
}

const NATIVE: Record<NativeRemoval, (code?: string) => Notice> = {
  removed: () => ({
    tone: "ok",
    title: "Site desconectado e removido do SignPort Desktop",
    detail: ["Daqui em diante o SignPort Desktop não libera assinaturas para este site."],
  }),
  absent: () => ({
    tone: "ok",
    title: "Site desconectado",
    detail: ["O SignPort Desktop já não reconhecia este site."],
  }),
  declined: () => ({
    tone: "warn",
    title: "Site desconectado, mas a remoção no SignPort Desktop não foi aprovada",
    detail: [
      "Neste navegador o site não tem mais acesso. O registro no SignPort Desktop continua: ele ainda reconhece o site neste computador.",
      "Para remover também lá, clique em “Verificar” e peça a remoção de novo.",
    ],
  }),
  changed: () => ({
    tone: "warn",
    title: "Site desconectado neste navegador; o registro no SignPort Desktop mudou durante a remoção",
    detail: [
      "O registro no SignPort Desktop pode continuar: ele pode ainda reconhecer o site. Clique em “Verificar” para conferir e peça a remoção de novo.",
    ],
  }),
  unreachable: (code) => ({
    tone: "warn",
    title: "Site desconectado neste navegador; o SignPort Desktop não foi alcançado",
    detail: [
      code === undefined ? codeText("NATIVE_DISCONNECTED") : codeText(code),
      "O registro no SignPort Desktop continua. Quando o aplicativo estiver disponível, clique em “Verificar” e peça a remoção.",
    ],
  }),
  unsupported: () => ({
    tone: "warn",
    title: "Site desconectado neste navegador; a versão do SignPort Desktop não permite remover",
    detail: [codeText("DRIVER_UNAVAILABLE"), "O registro no SignPort Desktop continua."],
  }),
  failed: (code) => ({
    tone: "warn",
    title: "Site desconectado neste navegador; a remoção no SignPort Desktop falhou",
    detail: [
      code === undefined ? codeText("INTERNAL_ERROR") : codeText(code),
      "O registro no SignPort Desktop continua.",
    ],
  }),
};

export function revokeNotice(result: RevokeResult): Notice {
  if (!result.ok) return { tone: "error", title: "Não foi possível desconectar o site", detail: [refusalText(result)] };
  const notice = NATIVE[result.native](result.nativeCode);
  return result.local === "partial"
    ? {
        ...notice,
        tone: "warn",
        detail: [
          "O navegador não confirmou a remoção do acesso. O site não tem mais permissão da extensão, mas confira em “Acesso ao site” nas configurações do navegador.",
          ...notice.detail,
        ],
      }
    : notice;
}

export interface SiteRow {
  origin: string;
  /** What is true of the connection, in words; a connection that lost its permission is never listed as active. */
  state: string;
  tone: Tone;
  since: string;
}

export function siteRows(result: ListResult): { rows: SiteRow[]; notice: Notice | null } {
  if (!result.ok) {
    return {
      rows: [],
      notice: { tone: "error", title: "Não foi possível ler os sites conectados", detail: [refusalText(result)] },
    };
  }
  const rows = result.sites.map((site): SiteRow => {
    const active = site.permission && site.registered;
    return {
      origin: site.origin,
      state: active ? "Conectado" : "Acesso suspenso: reconecte o site",
      tone: active ? "ok" : "warn",
      since: formatDate(site.approvedAt),
    };
  });
  const notice: Notice | null =
    result.rejected > 0
      ? {
          tone: "warn",
          title: "Algumas configurações inválidas foram ignoradas",
          detail: ["Se um site conectado não aparece, conecte-o de novo."],
        }
      : null;
  return { rows, notice };
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? ""
    : date.toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit", year: "numeric" });
}

interface ChangeEvent {
  addListener(listener: () => void): void;
}

/**
 * Site access can be removed or granted outside this page: the browser's own settings, or another tab. An open page
 * must not keep showing what it read when it was opened.
 */
export function watchSiteAccess(
  permissions: { onAdded: ChangeEvent; onRemoved: ChangeEvent },
  refresh: () => void,
): void {
  permissions.onAdded.addListener(() => refresh());
  permissions.onRemoved.addListener(() => refresh());
}
