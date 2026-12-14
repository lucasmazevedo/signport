// SPDX-License-Identifier: GPL-3.0-or-later
import { readFileSync } from "node:fs";
import { defineConfig } from "wxt";
import { ARTIFACTS, BUILD_TARGETS, outputDirectory } from "./scripts/artifacts.mjs";

// candidate (the default): the development host name. synthetic: the test-only one, never distributed.
const artifact = process.env.SIGNPORT_ARTIFACT ?? "candidate";
const host = ARTIFACTS[artifact];
if (!host) throw new Error("SIGNPORT_ARTIFACT must be candidate or synthetic");

export default defineConfig({
  srcDir: "src",
  imports: false,
  manifestVersion: 3,
  outDir: outputDirectory(artifact, process.env.SIGNPORT_OUT),
  manifest: ({ mode }) => ({
    name: "SignPort",
    description: "SignPort browser extension (development build).",
    permissions: ["nativeMessaging"],
    minimum_chrome_version: "111",
    // P2-D10: only development builds carry the fixed development identity.
    ...(mode === "development" ? { key: readFileSync("../desktop/dev/extension-key.pub.b64", "utf8").trim() } : {}),
  }),
  vite: () => ({
    define: { __NATIVE_HOST__: JSON.stringify(host) },
    build: { target: BUILD_TARGETS, modulePreload: false, sourcemap: process.env.SIGNPORT_SOURCEMAP === "1" },
  }),
});
