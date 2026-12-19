// SPDX-License-Identifier: GPL-3.0-or-later
// The only place an origin typed by a person, read from storage or taken from the browser becomes an approved
// origin (plan P3 §4, SPEC §27.1). Exactly an https origin as the canonical HttpsOrigin profile writes it: no
// wildcard, no credentials, no path, no redirect. P3-Q13: a build meant for distribution accepts DNS names only;
// a development run of the tool also accepts the single host name `localhost`. No IP address in any build.

export interface OriginPolicy {
  /** True only in a development run of the tool, never in a built artifact (P3-Q13). */
  allowLocalhost: boolean;
}

export type OriginProblem =
  | "empty"
  | "too-long"
  | "not-a-url"
  | "not-https"
  | "wildcard"
  | "credentials"
  | "path"
  | "not-canonical"
  | "non-ascii"
  | "ip-address"
  | "loopback"
  | "invalid-port"
  | "invalid-host";

export interface OriginOk {
  ok: true;
  /** The canonical origin: `https://host` or `https://host:port`, never `:443`. */
  origin: string;
  /** The match pattern to request and to register: the port is always explicit (plan P3 §4). */
  pattern: string;
}

export interface OriginRefused {
  ok: false;
  problem: OriginProblem;
  /** What the person most likely meant, when the input differs from it only in form. Shown, never used. */
  suggestion?: string;
}

export type OriginCheck = OriginOk | OriginRefused;

const MAX_LENGTH = 255;

/** The HttpsOrigin profile of packages/protocol (common.schema.json), so that an origin is never accepted that the host would refuse. */
const HTTPS_ORIGIN =
  /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::(?:[1-9]|[1-9][0-9]|[1-35-9][0-9]{2}|4[0-35-9][0-9]|44[0-24-9]|[1-9][0-9]{3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?$/;

function refuse(problem: OriginProblem, suggestion?: string): OriginRefused {
  return suggestion === undefined ? { ok: false, problem } : { ok: false, problem, suggestion };
}

/** A host that is an address: dotted or single-number IPv4 in any notation a URL parser reads, or any IPv6. */
function isIpAddress(hostname: string): boolean {
  return (
    hostname.startsWith("[") || /^[0-9.]+$/.test(hostname) || /^0x[0-9a-f]*$/i.test(hostname.split(".").at(-1) ?? "")
  );
}

export function parseOrigin(input: string, policy: OriginPolicy): OriginCheck {
  const text = input.trim();
  if (text.length === 0) return refuse("empty");
  if (text.length > MAX_LENGTH) return refuse("too-long");
  if (text.includes("*")) return refuse("wildcard");
  // Everything outside printable ASCII (white space, control characters, international names) is refused first,
  // so that the rest of the checks read one unambiguous string.
  const ascii = !/[^\x21-\x7e]/.test(text);
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return refuse("not-a-url");
  }
  if (url.protocol !== "https:") return refuse("not-https");
  if (url.username !== "" || url.password !== "" || text.includes("@")) return refuse("credentials");
  if (!ascii) return refuse("non-ascii", url.origin);
  if (url.search !== "" || url.hash !== "" || text.includes("?") || text.includes("#")) return refuse("path");
  if (url.pathname !== "/") return refuse("path", url.origin);
  if (text === `${url.origin}/`) return refuse("not-canonical", url.origin);
  if (text !== url.origin) return refuse("not-canonical", url.origin);
  // A trailing dot names the same host but is not the canonical form (and would be a different origin string).
  if (url.hostname.endsWith(".")) {
    return refuse("not-canonical", `https://${url.hostname.slice(0, -1)}${url.port === "" ? "" : `:${url.port}`}`);
  }
  // `new URL` rewrites a numeric host such as 0x7f.1 or 2130706433, so the host is judged after it, and an explicit
  // port is judged by the origin: the default port is never written.
  if (isIpAddress(url.hostname)) return refuse("ip-address");
  if (url.hostname === "localhost") {
    if (!policy.allowLocalhost) return refuse("loopback");
  } else if (url.hostname.endsWith(".localhost") || url.hostname === "localhost.") {
    return refuse("loopback");
  }
  if (!HTTPS_ORIGIN.test(url.origin)) return refuse("invalid-host");
  const port = url.port === "" ? "443" : url.port;
  if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65_535) return refuse("invalid-port");
  return { ok: true, origin: url.origin, pattern: `https://${url.hostname}:${port}/*` };
}

/**
 * The match pattern of an origin that has already passed `parseOrigin`, built the same way. Used by code that
 * holds only the stored origin (revocation, reconciliation); a stored value that does not pass is never used.
 */
export function patternOf(origin: string, policy: OriginPolicy): string | null {
  const parsed = parseOrigin(origin, policy);
  return parsed.ok && parsed.origin === origin ? parsed.pattern : null;
}
