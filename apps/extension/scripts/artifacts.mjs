// SPDX-License-Identifier: GPL-3.0-or-later
// What the two artifact modes are (plan P3 §7, D1). The build and every check read this.

/** Artifact mode to native host name. */
export const ARTIFACTS = {
  candidate: "org.signport.nativehost",
  synthetic: "org.signport.extensiontest",
};
/** Third-party code that ends up inside the artifacts; the evidence build fails on any other. */
export const BUNDLED = ["@wxt-dev/browser@0.3.10", "ajv@8.20.0", "fast-deep-equal@3.1.3", "wxt@0.21.5"];
/**
 * Code the bundler writes into every output, which is no package of the lockfile and so absent from the
 * source-map package scan: Rolldown's runtime helpers (CommonJS wrapper, property copying, ESM interop).
 * Rolldown 1.3.4 is MIT (VoidZero Inc. & Contributors) and its THIRD-PARTY-LICENSE lists esbuild
 * (MIT, Copyright (c) 2020 Evan Wallace), from which the helpers derive.
 */
export const INJECTED_RUNTIME = ["rolldown@1.3.4 runtime helpers (derived from esbuild, MIT)"];
export const BROWSERS = ["chrome", "edge"];
export const BUILD_TARGETS = ["chrome111", "edge111"];

export function outputDirectory(artifact, base) {
  return base ?? `.output/${artifact}`;
}
