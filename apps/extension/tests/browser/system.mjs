// SPDX-License-Identifier: GPL-3.0-or-later
// The file system side of the runner: temporary directories it owns, the registration of the synthetic host
// inside a temporary profile only, and a read-only listing of the registration locations of installed browsers.
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { isOwnedDirectory } from "./runner.mjs";

/**
 * Registration locations of installed browsers, listed only to prove they do not change. The user-level name
 * of Chrome for Testing on macOS is not verified, so both spellings are listed.
 */
export function registrationDirectories() {
  if (process.platform === "darwin") {
    const user = [
      "Google/Chrome",
      "Google/ChromeForTesting",
      "Google/Chrome for Testing",
      "Chromium",
      "Microsoft Edge",
    ];
    return [
      ...user.map((name) => join(homedir(), "Library/Application Support", name, "NativeMessagingHosts")),
      "/Library/Google/Chrome/NativeMessagingHosts",
      "/Library/Google/ChromeForTesting/NativeMessagingHosts",
      "/Library/Application Support/Chromium/NativeMessagingHosts",
      "/Library/Microsoft/Edge/NativeMessagingHosts",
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

export function createSystem({ hostScript, locations = registrationDirectories }) {
  return {
    mkdtemp: (prefix) => mkdtemp(join(tmpdir(), prefix)),
    mkdir: (path) => mkdir(path, { recursive: true, mode: 0o700 }),
    // Only a directory this run created: under the temporary directory, one level, with the work prefix.
    async rmOwned(path) {
      if (!isOwnedDirectory(path, tmpdir())) throw new Error("refusing to remove a directory the run does not own");
      await rm(path, { recursive: true, force: true });
    },
    async writeHostWrapper(space) {
      const wrapper = join(space.dir, "host.sh");
      const body = `#!/bin/sh\nexec "${process.execPath}" "${hostScript}" --serve "${join(space.dir, "scenario")}" "${join(space.state, "trace")}"\n`;
      await writeFile(wrapper, body, { mode: 0o700 });
      await chmod(wrapper, 0o700);
    },
    writeRegistration: (space, allowed) =>
      writeFile(
        join(space.registrations, "org.signport.extensiontest.json"),
        JSON.stringify({
          name: "org.signport.extensiontest",
          description: "test only",
          path: join(space.dir, "host.sh"),
          type: "stdio",
          allowed_origins: allowed,
        }),
      ),
    clearRegistration: (space) => rm(join(space.registrations, "org.signport.extensiontest.json"), { force: true }),
    // `world` is the synthetic registry of protocol 2 ({ dual, trust }); D1 scenarios pass none.
    async resetState(space, processes, _scenarioId, world = {}) {
      await rm(space.state, { recursive: true, force: true });
      await mkdir(space.state, { recursive: true, mode: 0o700 });
      await writeFile(join(space.dir, "scenario"), JSON.stringify({ processes, ...world }));
    },
    async readTrace(space) {
      try {
        return (await readFile(join(space.state, "trace"), "utf8"))
          .split("\n")
          .filter(Boolean)
          .map((line) => JSON.parse(line));
      } catch (error) {
        if (error.code === "ENOENT") return [];
        throw error;
      }
    },
    /** Entry names, and the content hash of anything of SignPort. Read only. */
    async snapshot() {
      const state = {};
      for (const directory of locations()) {
        let names;
        try {
          names = (await readdir(directory)).sort();
        } catch (error) {
          if (error.code !== "ENOENT") throw error;
          state[directory] = null;
          continue;
        }
        state[directory] = await Promise.all(
          names.map(async (name) => {
            const hash = name.includes("signport")
              ? createHash("sha256")
                  .update(await readFile(join(directory, name)))
                  .digest("hex")
              : "";
            return `${name} ${hash}`;
          }),
        );
      }
      return state;
    },
  };
}
