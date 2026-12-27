// SPDX-License-Identifier: GPL-3.0-or-later
// The stand-in of the watchdog tests must never outlive the run that started it.
import { fork } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const WORKER = fileURLToPath(new URL("./fixtures-campaign/worker-child.mjs", import.meta.url));
const start = (...args) => fork(WORKER, args, { stdio: ["ignore", "ignore", "ignore", "ipc"] });
const exit = (child) => new Promise((resolve) => child.once("exit", resolve));
const firstMessage = (child) => new Promise((resolve) => child.once("message", resolve));

describe("campaign worker stand-in", () => {
  it("ends a blocked loop by itself", async () => {
    const child = start("blocked-loop", "200");
    expect(await exit(child)).toBe(1);
  }, 10_000);

  it.each(["quiet-beating", "overrun"])(
    "ends when its parent goes away (%s)",
    async (mode) => {
      const child = start(mode);
      await firstMessage(child);
      child.disconnect();
      expect(await exit(child)).toBe(1);
    },
    10_000,
  );
});
