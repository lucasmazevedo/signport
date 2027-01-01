// SPDX-License-Identifier: GPL-3.0-or-later
// ADR-0025: only the development server may name the pilot host, and only when it alone is asked for.
import { afterEach, describe, expect, it, vi } from "vitest";
import config from "../../wxt.config";

const host = (command, mode) =>
  JSON.parse(config.vite({ command, mode, browser: "chrome", manifestVersion: 3 }).define.__NATIVE_HOST__);

describe("the pilot host switch", () => {
  afterEach(() => vi.unstubAllEnvs());

  it.each(["development", "production"])("is ignored by a build in %s mode", (mode) => {
    vi.stubEnv("SIGNPORT_PILOT_HOST", "1");
    expect(host("build", mode)).toBe("org.signport.nativehost");
  });

  it("selects the pilot host of the development server only when asked", () => {
    vi.stubEnv("SIGNPORT_PILOT_HOST", "1");
    expect(host("serve", "development")).toBe("org.signport.pilot");
    expect(host("serve", "production")).toBe("org.signport.nativehost");
  });

  it("selects neither test host when both are asked for", () => {
    vi.stubEnv("SIGNPORT_PILOT_HOST", "1");
    vi.stubEnv("SIGNPORT_ACCEPTANCE_HOST", "1");
    expect(host("serve", "development")).toBe("org.signport.nativehost");
  });
});
