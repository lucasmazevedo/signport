// SPDX-License-Identifier: GPL-3.0-or-later
// What the person is told, and when. Every operation that may need a native gesture announces it BEFORE the browser action and,
// with the ready gate, waits until the person says they are watching. The acknowledgement only orders the steps: it is never
// evidence of a permission, which is measured in the browser.
import { monotonicMs } from "../bounded.mjs";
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
  let given = null; // the number of the last instruction of this scenario
  const observed = MATRIX.some((row) => row.human?.scenario === scenarioId);
  const announce = async (line, meta = {}) => {
    const { gate } = ports;
    // Armed before the instruction, and numbered: an acknowledgement of an earlier instruction never answers this one.
    const step = gate?.arm();
    given = step ?? null;
    ports.say(
      gate ? `${line} Quando estiver pronto, confirme com: ready --step ${step} (só então a ação é disparada).` : line,
    );
    // Durable before anything is triggered: the instruction that was given is part of the evidence.
    ports.event?.("operator-instruction", { step: step ?? null, scenarioId, gate: Boolean(gate), ...meta });
    if (!gate) return;
    const waitForPerson = async () => {
      const until = monotonicMs() + readyWaitMs;
      while (monotonicMs() < until) {
        if (await gate.acknowledged(step)) {
          ports.event?.("readiness-acknowledged", { step, scenarioId });
          return;
        }
        await ports.sleep(pollMs);
      }
      throw new OperatorTimeout("the person did not confirm readiness within the wait: nothing was triggered");
    };
    // The person's time has its own window: it neither consumes the automated budget nor stops the watchdog.
    if (ports.human) await ports.human(`readiness of step ${step}`, readyWaitMs + 5_000, waitForPerson, meta.action);
    else await waitForPerson();
  };
  return {
    beforePermission: ({ origin, expect }) =>
      announce(instruction({ browser, scenarioId, origin, expect }), {
        origin,
        expect,
        action: expect === "DENY" ? "negar permissão" : "permitir acesso",
      }),
    async afterPermission({ answered }) {
      // Asked also when nothing answered: "no prompt" is an observation too.
      if (observed && given !== null)
        ports.say(
          `${NAMES[browser] ?? browser} — observação — registre só o que VOCÊ viu e fez: observe --browser ${browser} --step ${given} --prompt yes|no|uncertain --action allow|deny|close|none|uncertain`,
        );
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
  return (scenario, run) => ({
    promptWaitMs,
    // `run` (the scenario's bounded executor, when there is one) supplies the person's bound and the durable events; once the
    // scenario has ended its `say` and `event` are silent, so an orphaned operation cannot speak for a later scenario.
    operator: createOperator({
      browser,
      scenarioId: scenario.id,
      ports: { ...ports, human: run?.human, event: run?.event, say: run?.say ?? ports.say },
      session,
    }),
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
      // Only an acknowledgement of THIS instruction is consumed: a late one for another step is left for its own.
      if (given !== String(wanted)) return false;
      remove(file);
      return true;
    },
  };
}
