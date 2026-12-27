// SPDX-License-Identifier: GPL-3.0-or-later
// ADR-0023: only the development server may name the synthetic acceptance host; nothing that builds an artifact can.
import { afterEach, describe, expect, it, vi } from "vitest";
import config from "../../wxt.config";

const host = (command, mode) =>
  JSON.parse(config.vite({ command, mode, browser: "chrome", manifestVersion: 3 }).define.__NATIVE_HOST__);

describe("the synthetic acceptance host switch", () => {
  afterEach(() => vi.unstubAllEnvs());

  it.each(["development", "production"])("is ignored by a build in %s mode", (mode) => {
    vi.stubEnv("SIGNPORT_ACCEPTANCE_HOST", "1");
    expect(host("build", mode)).toBe("org.signport.nativehost");
  });

  it("selects the host of the development server only when asked", () => {
    vi.stubEnv("SIGNPORT_ACCEPTANCE_HOST", "");
    expect(host("serve", "development")).toBe("org.signport.nativehost");
    vi.stubEnv("SIGNPORT_ACCEPTANCE_HOST", "1");
    expect(host("serve", "development")).toBe("org.signport.syntheticacceptance");
    expect(host("serve", "production")).toBe("org.signport.nativehost");
  });
});
