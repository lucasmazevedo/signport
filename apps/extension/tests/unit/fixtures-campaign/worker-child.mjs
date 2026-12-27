// SPDX-License-Identifier: GPL-3.0-or-later
// A stand-in for the campaign process, for the watchdog tests only: it behaves as told by its first argument.
const mode = process.argv[2];
const beat = (snapshot) => process.send({ type: "heartbeat", snapshot });
const base = { browser: "chrome", scenario: "s", operation: null, elapsedMs: 0, limitMs: null, remainingMs: null };
// Nothing here outlives its parent. A run killed from outside (a mutant past its time) used to leave the spinning
// stand-in consuming a processor for days: a blocked loop hears nothing, so its spin has an end of its own.
const spinLimitMs = Number(process.argv[3] ?? 60_000);
process.on("disconnect", () => process.exit(1));
if (mode === "finish") {
  beat(base);
  process.send({ type: "progress", line: "[Chrome] hello" });
  process.send({ type: "finished" }, () => process.exit(0));
} else if (mode === "blocked-loop") {
  beat(base);
  // A synchronous spin: no timer, no message, nothing an in-process timeout could interrupt.
  setTimeout(() => {
    const end = Date.now() + spinLimitMs;
    while (Date.now() < end);
    process.exit(1);
  }, 50);
} else if (mode === "overrun") {
  // The beats go on, the same operation is reported far past its own bound: the bound did not act.
  let elapsed = 0;
  setInterval(() => {
    elapsed += 60;
    beat({ ...base, operation: "worker.evaluate", elapsedMs: elapsed, limitMs: 100, remainingMs: 0 });
  }, 20);
} else if (mode === "crash") {
  beat(base);
  process.exit(7);
} else if (mode === "human-wait") {
  // A long wait for a person: reported as an operation with its own, long bound; the beats go on.
  const started = Date.now();
  setInterval(() => {
    const elapsed = Date.now() - started;
    beat({
      ...base,
      operation: "readiness",
      elapsedMs: elapsed,
      limitMs: 100_000,
      remainingMs: 100_000 - elapsed,
      waitingForHuman: true,
    });
    if (elapsed > 400) process.send({ type: "finished" }, () => process.exit(0));
  }, 20);
}
if (mode === "storage-failure") {
  beat(base);
  process.send({ type: "storage-failure", code: "ENOSPC", kind: "scenario-completed" });
  setInterval(() => beat(base), 20); // alive and beating: only the message can say that the evidence is lost
} else if (mode === "quiet-beating") {
  setInterval(() => beat(base), 20);
} else if (mode === "append-forever") {
  // Appends durable lines without end until it is killed from outside (the test kills it in the middle of a write).
  const { appendEvent } = await import("../../browser/windows/journal.mjs");
  const file = process.argv[3];
  process.send({ type: "progress", line: "writing" });
  for (let i = 0; ; i += 1)
    appendEvent(file, { v: 1, seq: i, kind: "operation", operation: `op-${i}`, pad: "x".repeat(2000) });
}
