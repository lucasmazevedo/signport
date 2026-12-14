// SPDX-License-Identifier: GPL-3.0-or-later
// What the two artifact modes are (plan P3 §7, D1). The build and every check read this.

/** Artifact mode to native host name. */
export const ARTIFACTS = {
  candidate: "org.signport.nativehost",
  synthetic: "org.signport.extensiontest",
};
/** Third-party code that ends up inside the artifacts; the evidence build fails on any other. */
export const BUNDLED = ["@wxt-dev/browser@0.3.10", "ajv@8.20.0", "fast-deep-equal@3.1.3", "wxt@0.21.5"];
export const BROWSERS = ["chrome", "edge"];
export const BUILD_TARGETS = ["chrome111", "edge111"];

export function outputDirectory(artifact, base) {
  return base ?? `.output/${artifact}`;
}
