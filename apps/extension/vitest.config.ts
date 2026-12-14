// SPDX-License-Identifier: GPL-3.0-or-later
import { defineConfig } from "vitest/config";
import { ARTIFACTS } from "./scripts/artifacts.mjs";

export default defineConfig({
  define: { __NATIVE_HOST__: JSON.stringify(ARTIFACTS.candidate) },
  test: { include: ["tests/unit/**/*.test.{ts,mjs}"], environment: "node" },
});
