// SPDX-License-Identifier: GPL-3.0-or-later
import { defineConfig } from "vitest/config";
import { ARTIFACTS } from "./scripts/artifacts.mjs";

export default defineConfig({
  // Tests of the origin rules name the policy they use; the default is the one of a build meant for distribution.
  define: { __NATIVE_HOST__: JSON.stringify(ARTIFACTS.candidate), __ALLOW_LOCALHOST__: "false" },
  test: { include: ["tests/unit/**/*.test.{ts,mjs}"], environment: "node" },
});
