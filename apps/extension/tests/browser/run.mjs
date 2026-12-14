// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic artifacts in a real Chromium against the synthetic host (plan P3 §7, D1). Nothing is downloaded:
// SIGNPORT_BROWSER_PATH names an already verified executable of the revision playwright-core pins.
//
// The host is registered only inside the temporary user data directory. The registrations of installed
// browsers are listed before and after and must not change; nothing is written outside the temporary directory.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { ARTIFACTS, BROWSERS } from "../../scripts/artifacts.mjs";

const HOST = ARTIFACTS.synthetic;
const root = fileURLToPath(new URL("../../", import.meta.url));

function registrationDirectories() {
  if (process.platform === "darwin") {
    const user = ["Google/Chrome", "Google/ChromeForTesting", "Chromium", "Microsoft Edge"];
    const system = ["Google/Chrome", "Google/ChromeForTesting", "Chromium", "Microsoft/Edge"];
    return [
      ...user.map((name) => join(homedir(), "Library/Application Support", name, "NativeMessagingHosts")),
      ...system.map((name) =>
        name === "Chromium"
          ? "/Library/Application Support/Chromium/NativeMessagingHosts"
          : join("/Library", name, "NativeMessagingHosts"),
      ),
    ];
  }
  if (process.platform === "linux") {
    return [
      ...["google-chrome", "google-chrome-for-testing", "chromium", "microsoft-edge"].map((name) =>
        join(homedir(), ".config", name, "NativeMessagingHosts"),
      ),
      "/etc/opt/chrome/native-messaging-hosts",
      "/etc/opt/chrome_for_testing/native-messaging-hosts",
      "/etc/chromium/native-messaging-hosts",
      "/etc/opt/edge/native-messaging-hosts",
    ];
  }
  throw new Error(`unsupported platform ${process.platform}`);
}

/** Entry names, and the content hash of anything of SignPort. Read only. */
async function snapshot() {
  const state = {};
  for (const directory of registrationDirectories()) {
    let names;
    try {
      names = (await readdir(directory)).sort();
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      state[directory] = null;
      continue;
    }
    state[directory] = [];
    for (const name of names) {
      const hash = name.includes("signport")
        ? createHash("sha256")
            .update(await readFile(join(directory, name)))
            .digest("hex")
        : "";
      state[directory].push(`${name} ${hash}`);
    }
  }
  return state;
}

async function expectedVersion() {
  const file = new URL("browsers.json", import.meta.resolve("playwright-core/package.json"));
  const { browsers } = JSON.parse(await readFile(file, "utf8"));
  return browsers.find((entry) => entry.name === "chromium").browserVersion;
}

async function exercise(executablePath, browser) {
  const work = await mkdtemp(join(tmpdir(), "signport-extension-"));
  const profile = join(work, "profile");
  const scenario = join(work, "scenario");
  const wrapper = join(work, "host.sh");
  const registrations = join(profile, "NativeMessagingHosts");
  const manifest = join(registrations, `${HOST}.json`);
  const extension = join(root, ".output/synthetic", `${browser}-mv3`);
  await mkdir(registrations, { recursive: true });
  const host = join(root, "tests/host/host.mjs");
  await writeFile(wrapper, `#!/bin/sh\nexec "${process.execPath}" "${host}" --serve "${scenario}"\n`);
  await chmod(wrapper, 0o700);

  const context = await chromium.launchPersistentContext(profile, {
    executablePath,
    headless: process.env.SIGNPORT_BROWSER_HEADED !== "1",
    // Playwright adds --no-sandbox unless this is set.
    chromiumSandbox: true,
    // Nothing of the caller's environment reaches the browser or the host it starts.
    env: { HOME: work, PATH: "/usr/bin:/bin", TMPDIR: work },
    ignoreDefaultArgs: ["--disable-extensions"],
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  try {
    assert.equal(context.browser()?.version(), await expectedVersion(), "browser is not the pinned revision");
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
    const errors = [];
    worker.on("console", (message) => message.type() === "error" && errors.push(message.text()));
    const origin = `chrome-extension://${new URL(worker.url()).host}`;
    const register = (allowed) =>
      writeFile(
        manifest,
        JSON.stringify({
          name: HOST,
          description: "test only",
          path: wrapper,
          type: "stdio",
          allowed_origins: allowed,
        }),
      );

    const popup = async (name, behaviour, expected) => {
      await writeFile(scenario, behaviour);
      const page = await context.newPage();
      page.on("console", (message) => message.type() === "error" && errors.push(message.text()));
      page.on("pageerror", (error) => errors.push(error.message));
      await page.goto(`${origin}/popup.html`);
      await page.waitForSelector("body[data-done]", { timeout: 25_000 });
      for (const [id, pattern] of Object.entries(expected)) {
        assert.match((await page.textContent(`#${id}`)) ?? "", pattern, `${browser}: ${name}: #${id}`);
      }
      await page.close();
      console.log(`${browser}: ${name}: ok`);
    };

    await popup("host absent", "ok", { status: /Not available/, error: /^HOST_MISSING:/ });
    await register(["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]);
    await popup("origin refused", "ok", { error: /^ORIGIN_DENIED:/ });
    await register([`${origin}/`]);
    await popup("success", "ok", {
      status: /Connected/,
      application: /^0\.0\.0-synthetic$/,
      protocol: /^1$/,
      algorithms: /SHA-256, RSA_PKCS1_V1_5/,
      providers: /^none$/,
    });
    await popup("disconnect", "exit", { error: /^NATIVE_DISCONNECTED:/ });
    await popup("malformed", "malformed", { error: /^INVALID_MESSAGE:/ });
    await popup("wrong request id", "wrong-id", { error: /^INVALID_MESSAGE:/ });
    await popup("no common version", "unsupported", { error: /^VERSION_UNSUPPORTED:.*Host: 2\./ });
    await popup("timeout", "silent", { error: /^TIMEOUT:/ });
    assert.deepEqual(errors, [], `${browser}: console errors`);
  } finally {
    await context.close();
    await rm(work, { recursive: true, force: true });
  }
}

const executablePath = process.env.SIGNPORT_BROWSER_PATH;
if (!executablePath) {
  console.error("browser execution NOT RUN: SIGNPORT_BROWSER_PATH is not set (no browser is downloaded here)");
  process.exit(2);
}
const before = await snapshot();
for (const [directory, entries] of Object.entries(before)) {
  if (entries?.some((entry) => entry.startsWith(`${HOST}.`))) {
    throw new Error(`${directory} already registers ${HOST}; isolation cannot be established`);
  }
}
try {
  for (const browser of BROWSERS) await exercise(executablePath, browser);
} finally {
  assert.deepEqual(await snapshot(), before, "a registration outside the temporary profile changed");
  console.log(`registrations outside the temporary profile unchanged (${Object.keys(before).length} directories)`);
}
