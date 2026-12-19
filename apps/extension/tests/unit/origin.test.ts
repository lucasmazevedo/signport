// SPDX-License-Identifier: GPL-3.0-or-later
// EXT-06 and P3-Q13: which text becomes an origin that may be approved. Exactly an https origin as the canonical
// profile writes it, with the port part of its identity; a build meant for distribution refuses every loopback name
// and every address; only a development or synthetic build accepts `localhost`.
import { describe, expect, it } from "vitest";
import { type OriginPolicy, parseOrigin } from "../../src/lib/origin";

const distributed: OriginPolicy = { allowLocalhost: false };
const development: OriginPolicy = { allowLocalhost: true };

function accepted(text: string, policy = distributed): { origin: string; pattern: string } {
  const result = parseOrigin(text, policy);
  if (!result.ok) throw new Error(`expected ${text} to be accepted, got ${result.problem}`);
  return { origin: result.origin, pattern: result.pattern };
}

function problem(text: string, policy = distributed): string {
  const result = parseOrigin(text, policy);
  if (result.ok) throw new Error(`expected ${text} to be refused`);
  return result.problem;
}

describe("origin entry", () => {
  it("accepts a DNS name and requests an explicit port: 443 for the default one", () => {
    expect(accepted("https://app.example.com")).toEqual({
      origin: "https://app.example.com",
      pattern: "https://app.example.com:443/*",
    });
    expect(accepted("  https://app.example.com  ").origin).toBe("https://app.example.com");
  });

  it("keeps the port as part of the identity of the origin and of its pattern", () => {
    expect(accepted("https://app.example.com:8443")).toEqual({
      origin: "https://app.example.com:8443",
      pattern: "https://app.example.com:8443/*",
    });
    expect(accepted("https://app.example.com").pattern).not.toBe(accepted("https://app.example.com:8443").pattern);
    expect(accepted("https://app.example.com:65535").pattern).toBe("https://app.example.com:65535/*");
  });

  it("accepts a name with a single label and with digits and hyphens", () => {
    expect(accepted("https://intranet").pattern).toBe("https://intranet:443/*");
    expect(accepted("https://a-1.b2.example.com").origin).toBe("https://a-1.b2.example.com");
  });

  it.each([
    ["", "empty"],
    ["   ", "empty"],
    ["not a url", "not-a-url"],
    ["app.example.com", "not-a-url"],
    ["http://app.example.com", "not-https"],
    ["ftp://app.example.com", "not-https"],
    ["wss://app.example.com", "not-https"],
    ["https://*.example.com", "wildcard"],
    ["https://app.*", "wildcard"],
    ["*", "wildcard"],
    ["https://user@app.example.com", "credentials"],
    ["https://user:secret@app.example.com", "credentials"],
    ["https://app.example.com/path", "path"],
    ["https://app.example.com/?a=1", "path"],
    ["https://app.example.com?a=1", "path"],
    ["https://app.example.com#fragment", "path"],
    ["https://app.example.com/a/b", "path"],
  ])("refuses %j (%s)", (text, expected) => {
    expect(problem(text)).toBe(expected);
  });

  it.each([
    ["https://app.example.com/", "https://app.example.com"],
    ["https://APP.example.com", "https://app.example.com"],
    ["https://app.example.com:443", "https://app.example.com"],
    ["https://app.example.com.", "https://app.example.com"],
    ["https://app.example.com:08443", "https://app.example.com:8443"],
  ])("refuses %j because it is not the canonical origin, and says what is", (text, suggestion) => {
    const result = parseOrigin(text, distributed);
    expect(result).toMatchObject({ ok: false, problem: "not-canonical", suggestion });
  });

  it("refuses an international name and shows its ASCII form", () => {
    expect(parseOrigin("https://bücher.example", distributed)).toMatchObject({
      ok: false,
      problem: "non-ascii",
      suggestion: "https://xn--bcher-kva.example",
    });
    expect(accepted("https://xn--bcher-kva.example").origin).toBe("https://xn--bcher-kva.example");
  });

  it.each(["https://app.example.com:0", "https://app.example.com:65536", "https://app.example.com:99999"])(
    "refuses an invalid port %s",
    (text) => {
      expect(["not-a-url", "invalid-port", "invalid-host", "not-canonical"]).toContain(problem(text));
    },
  );

  it.each([
    "has space",
    "tab\tin",
    "https://app .example.com",
    "https://app.\nexample.com",
    "https://app.example.com\u0000",
  ])("refuses white space and control characters inside %j", (text) => {
    expect(parseOrigin(text, distributed).ok).toBe(false);
  });

  it.each([
    "https://a_b.example.com",
    "https://-a.example.com",
    "https://a-.example.com",
    `https://${"a".repeat(64)}.example.com`,
  ])("refuses %j, which the URL parser accepts and the canonical profile does not", (text) => {
    expect(problem(text)).toBe("invalid-host");
  });

  it("refuses a name longer than the canonical profile allows", () => {
    expect(problem(`https://${"a".repeat(250)}.example.com`)).toBe("too-long");
  });

  it("is total: any text gives a verdict and never throws", () => {
    for (const text of ["\u0000", "https://", "https:///", "https://[", "https://[::1", "%", "https://%zz", "\ud800"]) {
      expect(() => parseOrigin(text, distributed)).not.toThrow();
      expect(parseOrigin(text, distributed).ok).toBe(false);
    }
  });
});

describe("P3-Q13: addresses and loopback names", () => {
  it.each([
    "https://127.0.0.1",
    "https://127.0.0.1:8443",
    "https://10.0.0.5",
    "https://192.168.1.10:8443",
    "https://0.0.0.0",
    "https://[::1]",
    "https://[::1]:8443",
    "https://[2001:db8::1]",
    "https://2130706433",
    "https://0x7f.0.0.1",
    "https://0177.0.0.1",
    "https://127.1",
    "https://1.2.3",
    "https://256.256.256.256",
  ])("refuses the address %s in every build", (text) => {
    expect(["ip-address", "not-canonical", "not-a-url"]).toContain(problem(text, distributed));
    expect(["ip-address", "not-canonical", "not-a-url"]).toContain(problem(text, development));
  });

  it("refuses localhost in a build meant for distribution and accepts it only where the build says so", () => {
    expect(problem("https://localhost", distributed)).toBe("loopback");
    expect(problem("https://localhost:8443", distributed)).toBe("loopback");
    expect(accepted("https://localhost", development)).toEqual({
      origin: "https://localhost",
      pattern: "https://localhost:443/*",
    });
    expect(accepted("https://localhost:8443", development).pattern).toBe("https://localhost:8443/*");
  });

  it.each(["https://app.localhost", "https://x.y.localhost:8443", "https://localhost."])(
    "refuses the other loopback names such as %s even where localhost is accepted",
    (text) => {
      expect(parseOrigin(text, development).ok).toBe(false);
      expect(parseOrigin(text, distributed).ok).toBe(false);
    },
  );

  it("never accepts plain http, not even for localhost", () => {
    expect(problem("http://localhost", development)).toBe("not-https");
    expect(problem("http://localhost:8080", development)).toBe("not-https");
  });

  it("does not take a lookalike for localhost", () => {
    expect(accepted("https://localhost.example.com", distributed).origin).toBe("https://localhost.example.com");
    expect(accepted("https://notlocalhost", distributed).origin).toBe("https://notlocalhost");
  });
});
