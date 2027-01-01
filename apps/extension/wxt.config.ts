// SPDX-License-Identifier: GPL-3.0-or-later
import { appendFileSync, readFileSync } from "node:fs";
import { defineConfig } from "wxt";
import { ARTIFACTS, BUILD_TARGETS, outputDirectory } from "./scripts/artifacts.mjs";

// candidate (the default): the development host name. synthetic: the test-only one, never distributed.
const artifact = process.env.SIGNPORT_ARTIFACT ?? "candidate";
const built = ARTIFACTS[artifact];
if (!built) throw new Error("SIGNPORT_ARTIFACT must be candidate or synthetic");
// ADR-0023: a development server of the tool (`wxt`) may talk to the synthetic acceptance host instead, when asked to.
// It needs the command and the mode: `wxt build --mode development` and `wxt zip` produce artifacts, and
// `wxt --mode production` writes to the product output directory. A forgotten .env file must not turn any of them.
// ADR-0025: the same switch for the pilot host. Asking for both test hosts selects neither.
const nativeHost = (command: string, mode: string): string => {
  const development = command === "serve" && mode === "development";
  const acceptance = process.env.SIGNPORT_ACCEPTANCE_HOST === "1";
  const pilot = process.env.SIGNPORT_PILOT_HOST === "1";
  if (!development || acceptance === pilot) return built;
  return pilot ? "org.signport.pilot" : "org.signport.syntheticacceptance";
};
// P3-Q13: `localhost` is accepted only by a development run of the tool. No built artifact accepts it, the synthetic one
// included: the synthetic artifact differs from the candidate in the host name only, so that what is tested is what is
// distributed. No build accepts an IP address.
const allowLocalhost = (mode: string): boolean => mode === "development";

export default defineConfig({
  srcDir: "src",
  imports: false,
  manifestVersion: 3,
  outDir: outputDirectory(artifact, process.env.SIGNPORT_OUT),
  manifest: ({ mode }) => ({
    name: "SignPort",
    description: "SignPort browser extension (development build).",
    permissions: ["nativeMessaging", "scripting", "storage"],
    // Nothing is granted at install: the options page asks, for one origin at a time, from a click (plan P3 §4).
    optional_host_permissions: ["https://*/*"],
    minimum_chrome_version: "111",
    // P2-D10: only development builds carry the fixed development identity.
    ...(mode === "development" ? { key: readFileSync("../desktop/dev/extension-key.pub.b64", "utf8").trim() } : {}),
  }),
  vite: (env) => ({
    define: {
      __NATIVE_HOST__: JSON.stringify(nativeHost(env.command, env.mode)),
      __ALLOW_LOCALHOST__: JSON.stringify(allowLocalhost(env.mode)),
    },
    build: { target: BUILD_TARGETS, modulePreload: false, sourcemap: process.env.SIGNPORT_SOURCEMAP === "1" },
    plugins: [
      {
        // Records the configuration Vite actually resolved for each build of this run, when asked to. It
        // changes no output: the evidence build compares it with the intended browser and targets (review B-10).
        name: "signport-config-report",
        configResolved(config) {
          const report = process.env.SIGNPORT_CONFIG_REPORT;
          if (!report) return;
          const target = config.build.target;
          appendFileSync(
            report,
            `${JSON.stringify({ browser: env.browser, manifestVersion: env.manifestVersion, target: Array.isArray(target) ? target : [target] })}\n`,
          );
        },
      },
    ],
  }),
});
