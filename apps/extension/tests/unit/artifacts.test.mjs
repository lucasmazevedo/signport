// SPDX-License-Identifier: GPL-3.0-or-later
// The artifact tooling itself, without a build: byte-level inventories, one-to-one mode comparison, resolved
// build configuration and the host-identity and static checks (review B-06 to B-10).
import { describe, expect, it } from "vitest";
import { ARTIFACTS } from "../../scripts/artifacts.mjs";
import { checkConfigReports, compareModes } from "../../scripts/build-evidence.mjs";
import { CONTROLS, checkArtifact } from "../../scripts/check-artifacts.mjs";
import { inventory, inventoryDigest, sha256 } from "../../scripts/inventory.mjs";

describe("byte-level inventory", () => {
  it("hashes bytes, which text decoding and re-encoding would change", () => {
    const bytes = Buffer.from([0x41, 0xff, 0xfe, 0x42]);
    const roundTrip = Buffer.from(bytes.toString("utf8"), "utf8");
    expect(roundTrip.equals(bytes)).toBe(false);
    expect(inventory(new Map([["a", bytes]])).a).toEqual({ bytes: 4, sha256: sha256(bytes) });
    expect(sha256(bytes)).not.toBe(sha256(roundTrip));
  });
  it("is stable and independent of insertion order", () => {
    const one = inventory(
      new Map([
        ["b", Buffer.from("2")],
        ["a", Buffer.from("1")],
      ]),
    );
    const two = inventory(
      new Map([
        ["a", Buffer.from("1")],
        ["b", Buffer.from("2")],
      ]),
    );
    expect(inventoryDigest(one)).toBe(inventoryDigest(two));
    expect(inventoryDigest(one)).not.toBe(
      inventoryDigest(
        inventory(
          new Map([
            ["a", Buffer.from("1")],
            ["b", Buffer.from("3")],
          ]),
        ),
      ),
    );
  });
  it("changes the digest when only a size or a path changes", () => {
    const base = inventoryDigest(inventory(new Map([["a", Buffer.from("x")]])));
    expect(inventoryDigest(inventory(new Map([["b", Buffer.from("x")]])))).not.toBe(base);
    expect(inventoryDigest(inventory(new Map([["a", Buffer.from("xx")]])))).not.toBe(base);
  });
});

describe("candidate against synthetic", () => {
  const candidate = () =>
    new Map([
      ["background.js", Buffer.from(`const h="${ARTIFACTS.candidate}";`)],
      ["popup.html", Buffer.from("<p>")],
      ["chunks/popup-AAAAAAAA.js", Buffer.from("1")],
    ]);
  const synthetic = () =>
    new Map([
      ["background.js", Buffer.from(`const h="${ARTIFACTS.synthetic}";`)],
      ["popup.html", Buffer.from("<p>")],
      ["chunks/popup-AAAAAAAA.js", Buffer.from("1")],
    ]);
  it("accepts a difference that is only the host name", () => {
    expect(compareModes(candidate(), synthetic())).toEqual({ differing: ["background.js"], unexplained: [] });
  });
  it.each([
    ["an extra chunk", (files) => files.set("chunks/popup-BBBBBBBB.js", Buffer.from("2"))],
    [
      "two extra chunks that would normalize to one key",
      (files) => {
        files.set("chunks/popup-BBBBBBBB.js", Buffer.from("2"));
        files.set("chunks/popup-CCCCCCCC.js", Buffer.from("3"));
      },
    ],
    [
      "a renamed chunk",
      (files) => {
        files.delete("chunks/popup-AAAAAAAA.js");
        files.set("chunks/popup-DDDDDDDD.js", Buffer.from("1"));
      },
    ],
    ["a missing file", (files) => files.delete("popup.html")],
    ["an unexpected content difference", (files) => files.set("popup.html", Buffer.from("<p>changed"))],
    [
      "a difference beyond the host in the same file",
      (files) => files.set("background.js", Buffer.from(`const h="${ARTIFACTS.synthetic}";evil()`)),
    ],
    ["an executable resource", (files) => files.set("extra.js", Buffer.from("1"))],
  ])("rejects %s", (_name, change) => {
    const files = synthetic();
    change(files);
    expect(compareModes(candidate(), files).unexplained.length).toBeGreaterThan(0);
  });
  it("rejects a candidate file missing from the synthetic build", () => {
    const files = synthetic();
    files.delete("chunks/popup-AAAAAAAA.js");
    expect(compareModes(candidate(), files).unexplained).toEqual(["chunks/popup-AAAAAAAA.js: only in candidate"]);
  });
  it("rejects a difference that does not involve the host name", () => {
    const left = candidate();
    const right = synthetic();
    right.set("popup.html", Buffer.from("<p>other"));
    expect(compareModes(left, right).unexplained).toEqual(
      expect.arrayContaining([expect.stringContaining("popup.html")]),
    );
  });
});

describe("resolved build configuration", () => {
  const good = (browser) => JSON.stringify({ browser, manifestVersion: 3, target: ["chrome111", "edge111"] });
  it("accepts the intended browser and targets", () => {
    expect(checkConfigReports([good("chrome"), good("chrome")], "chrome")).toEqual([]);
  });
  it.each([
    ["no report", []],
    ["another browser", [good("edge")]],
    ["a fallback target", [JSON.stringify({ browser: "chrome", manifestVersion: 3, target: ["modules"] })]],
    ["a missing edge target", [JSON.stringify({ browser: "chrome", manifestVersion: 3, target: ["chrome111"] })]],
    [
      "manifest version 2",
      [JSON.stringify({ browser: "chrome", manifestVersion: 2, target: ["chrome111", "edge111"] })],
    ],
    [
      "one build resolved differently",
      [good("chrome"), JSON.stringify({ browser: "chrome", manifestVersion: 3, target: ["es2020"] })],
    ],
  ])("rejects %s", (_name, lines) => {
    expect(checkConfigReports(lines, "chrome").length).toBeGreaterThan(0);
  });
});

describe("static checks of a minimal artifact", () => {
  const manifest = {
    manifest_version: 3,
    name: "SignPort",
    description: "SignPort browser extension (development build).",
    version: "0.0.1",
    permissions: ["nativeMessaging", "scripting", "storage"],
    optional_host_permissions: ["https://*/*"],
    minimum_chrome_version: "111",
    background: { service_worker: "background.js" },
    action: { default_title: "SignPort diagnostics", default_popup: "popup.html" },
    options_ui: { open_in_tab: true, page: "options.html" },
  };
  /** The shape the build emits: one constant, handed on as the `host` option, and calls that pass it through. */
  const background = (artifact, extra = "") =>
    `const host = "${ARTIFACTS[artifact]}"; const config = { api: { connectNative: (h) => chrome.runtime.connectNative(h) }, host: host }; const policy = { allowLocalhost: !1 }; ${extra}`;
  const base = (artifact) =>
    new Map([
      ["manifest.json", Buffer.from(JSON.stringify(manifest))],
      ["background.js", Buffer.from(background(artifact))],
      [
        "popup.html",
        Buffer.from(
          '<!DOCTYPE html><meta charset="utf-8"><script type="module" src="/chunks/popup-AAAAAAAA.js"></script>',
        ),
      ],
      ["chunks/popup-AAAAAAAA.js", Buffer.from("export {};")],
      [
        "options.html",
        Buffer.from(
          '<!DOCTYPE html><meta charset="utf-8"><meta name="manifest.open_in_tab" content="true"><script type="module" src="/chunks/options-AAAAAAAA.js"></script>',
        ),
      ],
      ["chunks/options-AAAAAAAA.js", Buffer.from("export {};")],
      ["bridge.js", Buffer.from("(function(){var t=()=>{};return t()})();")],
    ]);
  it.each(Object.keys(ARTIFACTS))("passes the %s artifact", (artifact) => {
    expect(checkArtifact(base(artifact), { artifact, version: "0.0.1" })).toEqual([]);
  });
  it.each(Object.keys(ARTIFACTS))("rejects every negative control on the %s artifact", (artifact) => {
    for (const [name, message, change] of CONTROLS) {
      const files = base(artifact);
      change(files, artifact);
      const failures = checkArtifact(files, { artifact, version: "0.0.1" });
      expect(
        failures.some((failure) => message.test(failure)),
        `${artifact}: ${name}: ${failures}`,
      ).toBe(true);
    }
  });
  it.each([
    ["a suffix", (host) => `${host}.dev`],
    ["a longer last label", (host) => `${host}_x`],
    ["a prefix", (host) => `x${host}`],
    ["an uppercase variant", (host) => host.replace("signport", "signPort")],
  ])("does not accept %s of the host name", (_name, alter) => {
    const files = base("candidate");
    files.set(
      "background.js",
      Buffer.from(background("candidate").replace(ARTIFACTS.candidate, alter(ARTIFACTS.candidate))),
    );
    expect(checkArtifact(files, { artifact: "candidate", version: "0.0.1" })).not.toEqual([]);
  });
  it("does not accept the other mode's host, in either direction", () => {
    for (const [artifact, other] of [
      ["candidate", "synthetic"],
      ["synthetic", "candidate"],
    ]) {
      const files = base(artifact);
      files.set("background.js", Buffer.from(background(artifact).replace(ARTIFACTS[artifact], ARTIFACTS[other])));
      expect(checkArtifact(files, { artifact, version: "0.0.1" })).not.toEqual([]);
    }
  });
  it("does not reject inert text that merely looks like code", () => {
    const files = base("candidate");
    files.set(
      "background.js",
      Buffer.from(background("candidate", 'const note = "call setTimeout(\\"x\\") later"; setTimeout(() => 1, 1);')),
    );
    expect(checkArtifact(files, { artifact: "candidate", version: "0.0.1" })).toEqual([]);
  });
  it("accepts a native call that passes a parameter or the approved name through", () => {
    const files = base("synthetic");
    files.set(
      "background.js",
      Buffer.from(
        background(
          "synthetic",
          `chrome.runtime.sendNativeMessage("${ARTIFACTS.synthetic}", {}); chrome.runtime.connectNative(host);`,
        ),
      ),
    );
    expect(checkArtifact(files, { artifact: "synthetic", version: "0.0.1" })).toEqual([]);
  });
  it("rejects a call to another host even when the approved name appears elsewhere in the file", () => {
    for (const artifact of Object.keys(ARTIFACTS)) {
      const files = base(artifact);
      files.set("background.js", Buffer.from(background(artifact, 'chrome.runtime.connectNative("com.other.host");')));
      const failures = checkArtifact(files, { artifact, version: "0.0.1" });
      expect(failures.join()).toMatch(/connectNative is called with com\.other\.host/);
    }
  });
  it("rejects a native API reference that is not a direct call, and a missing host constant", () => {
    const aliased = base("candidate");
    aliased.set("background.js", Buffer.from(background("candidate", "const f = chrome.runtime.sendNativeMessage;")));
    expect(checkArtifact(aliased, { artifact: "candidate", version: "0.0.1" }).join()).toMatch(/without a direct call/);
    const bare = base("candidate");
    bare.set("background.js", Buffer.from(`const host = "${ARTIFACTS.candidate}"; connect({ api: {}, host: "x" });`));
    expect(checkArtifact(bare, { artifact: "candidate", version: "0.0.1" }).join()).toMatch(/host option must be/);
  });
  describe("binding of the native host argument", () => {
    const check = (extra, artifact = "synthetic") => {
      const files = base(artifact);
      files.set("background.js", Buffer.from(background(artifact, extra)));
      return checkArtifact(files, { artifact, version: "0.0.1" }).join("\n");
    };
    it("rejects an unrelated string binding even when the approved name is present", () => {
      expect(check('const h = "com.evil"; chrome.runtime.connectNative(h);')).toMatch(/connectNative is called with h/);
    });
    it("rejects an unrelated parameter and an unresolved global", () => {
      expect(check("function f(h) { chrome.runtime.sendNativeMessage(h, {}); }")).toMatch(
        /sendNativeMessage is called with h/,
      );
      expect(check("chrome.runtime.connectNative(someGlobal);")).toMatch(/someGlobal/);
    });
    it("rejects an arrow function parameter that is not the adapter", () => {
      expect(check("const f = (h) => chrome.runtime.connectNative(h);")).toMatch(/connectNative is called with h/);
    });
    it("accepts the approved constant, the host option and the adapter parameter", () => {
      expect(check("chrome.runtime.connectNative(host);")).toBe("");
      expect(check("async function t({ api, host: n }) { return api.connectNative(n); }")).toBe("");
    });
    it("is not confused by the same minified name in another function or block", () => {
      expect(
        check(
          'function a() { const n = "x"; return n; } function b({ host: n }) { return chrome.runtime.connectNative(n); }',
        ),
      ).toBe("");
      expect(check('function b({ host: n }) { { const m = "x"; } return chrome.runtime.connectNative(n); }')).toBe("");
    });
    it("sees a shadowing that makes the name another binding", () => {
      expect(check('function b({ host: n }) { { const n = "com.evil"; chrome.runtime.connectNative(n); } }')).toMatch(
        /called with n/,
      );
    });
    it("rejects a spread override and text in a host property, and accepts a plain pass-through", () => {
      expect(check('f({ ...opts, host: "com.evil" });')).toMatch(/next to a spread/);
      expect(check('f({ host: "com.evil" });')).toMatch(/is the text/);
      expect(check("f({ client: 1, host: someVersions });")).toBe("");
    });
  });
});
