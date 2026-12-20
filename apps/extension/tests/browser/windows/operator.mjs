// SPDX-License-Identifier: GPL-3.0-or-later
// What the person is told, and when. Every operation that may need a native gesture announces it BEFORE the browser action and,
// with the ready gate, waits until the person says they are watching. The acknowledgement only orders the steps: it is never
// evidence of a permission, which is measured in the browser.
import { OperatorTimeout } from "../d3-scenarios.mjs";
import { MATRIX } from "./matrix.mjs";

export const READY_WAIT_MS = 600_000;
const NAMES = { chrome: "Chrome", edge: "Edge" };

export const rowsOf = (scenarioId) =>
  MATRIX.filter((row) => row.ids.includes(scenarioId))
    .map((row) => row.row)
    .join("/") || scenarioId;

export function instruction({ browser, scenarioId, origin, expect }) {
  const what =
    expect === "DENY"
      ? `RECUSE o acesso a ${origin} no aviso do navegador (DENY)`
      : `permita o acesso a ${origin} no aviso do navegador (ALLOW)`;
  return `${NAMES[browser] ?? browser} — ${rowsOf(scenarioId)} — ${what}. [${scenarioId}] Se nenhum aviso aparecer, não faça nada.`;
}

/**
 * ports: say(line); gate (null without the ready gate) with arm() (forget an earlier acknowledgement; returns the number of the
 * instruction) and async acknowledged(step) (true only for that number, and consumes it);
 * sleep(ms). `session` is shared by the scenarios of one run.
 */
export function createOperator({
  browser,
  scenarioId,
  ports,
  session = {},
  readyWaitMs = READY_WAIT_MS,
  pollMs = 500,
}) {
  const announce = async (line) => {
    const { gate } = ports;
    // Armed before the instruction, and numbered: an acknowledgement of an earlier instruction never answers this one.
    const step = gate?.arm();
    ports.say(
      gate ? `${line} Quando estiver pronto, confirme com: ready --step ${step} (só então a ação é disparada).` : line,
    );
    if (!gate) return;
    for (let waited = 0; waited < readyWaitMs; waited += pollMs) {
      if (await gate.acknowledged(step)) return;
      await ports.sleep(pollMs);
    }
    throw new OperatorTimeout("the person did not confirm readiness within the wait: nothing was triggered");
  };
  return {
    beforePermission: ({ origin, expect }) => announce(instruction({ browser, scenarioId, origin, expect })),
    async afterPermission({ answered }) {
      if (!answered || session.wordingAsked) return;
      session.wordingAsked = true;
      ports.say(
        `${NAMES[browser] ?? browser} — W06 — registre agora o texto do aviso que apareceu (ou "none"), com: answer --id prompt --status pass|fail --note "<texto>".`,
      );
    },
    /** A gesture in the browser's own UI: the script then waits and measures, so there is no click of its own to hold back. */
    gesture: (text) => ports.say(`${NAMES[browser] ?? browser} — ${rowsOf(scenarioId)} — ${text} [${scenarioId}]`),
  };
}

/** What the assisted campaign adds to the kit of one scenario: its wait for the native prompt and the person's instructions. */
export function campaignKitExtras({ browser, promptWaitMs, ports, session }) {
  return (scenario) => ({
    promptWaitMs,
    operator: createOperator({ browser, scenarioId: scenario.id, ports, session }),
  });
}

/** The ready gate on a file: `ready --step N` writes N. An acknowledgement counts once, for the instruction it names. */
export function fileGate({ file, exists, read, remove }) {
  let step = 0;
  return {
    arm() {
      remove(file);
      step += 1;
      return step;
    },
    acknowledged(wanted) {
      if (!exists(file)) return false;
      const given = read(file).trim();
      remove(file);
      return given === String(wanted);
    },
  };
}
