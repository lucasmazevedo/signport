<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Assisted Windows 11 campaign (P3-D3, level B)

Test only. Synthetic data only. Read `docs/plans/P3-D3-windows-procedure.md` first: it has the design, the commands, the acceptance
matrix and the prompt for the Claude Code of the Windows machine.

- `campaign.mjs`: one tool, subcommands `preflight`, `prepare`, `start`, `run` (a supervisor of `run-worker`), `ready`, `answer`, `observe`, `report`, `status`, `stop`, `cleanup`. W05–W08 pass only with what a person saw (`observe`), and the refusal step runs first, only on a profile never asked for access. The
  Windows specific parts (registry through `reg.exe`, App Paths, processes) are in this file; nothing else is Windows specific.
- `lib.mjs`: the pure decisions (registration and removal plans, wrapper text, presets, row and report status), unit tested on any machine.
- `matrix.mjs`: the 26 rows and the ids they map to. `steps.mjs`: the scenarios that need a gesture in the browser's own UI.

PowerShell wrappers were not added: they would duplicate `campaign.mjs`, and Node is already a requirement of the extension. Not run on
Windows yet. It writes nothing tracked in the repository (`prepare` may create the ignored `node_modules` and `.output`); evidence goes to `%USERPROFILE%\signport-d3-evidence\<sha8>-<nonce>`.
- `discovery.mjs`: how `start` identifies the extension the person loaded (identity, binding to the artifact folder, contradictions, ambiguity) and the order of the registration; decisions only, through injected ports, tested in `tests/unit/windows-discovery.test.mjs`.
- `operator.mjs`: the instruction given before every operation that may need a native gesture, and the readiness acknowledgement. `../d3-intercept.mjs` answers the synthetic web hop by hop; `../routing-check.mjs` checks that routing alone in a real browser.
- `../bounded.mjs`: monotonic deadlines for every automation operation, the automated budget of a scenario (a person's waits excluded), orphan isolation, progress lines. `../d3-worker.mjs`: the candidate's service worker (identity-bound lookup, bounded evaluation, the observed lifecycle). `../worker-lifecycle-check.mjs`: checks that behaviour in a stock browser with its own component extensions (no SignPort extension).
- `journal.mjs`: the append-only evidence journal and its deterministic reconstruction. `supervisor.mjs`: the watchdog (a second process). `groups.mjs`: diagnostic groups and the conditions of a resume.
- `browser-control.mjs`: the normal close of the browser (`Browser.close`, then proof that every process of the profile ended and the profile lock is released), which processes belong to a profile, the host patterns the browser recorded in a closed profile. `../browser-close-check.mjs`: shows in a stock browser that a CDP disconnection is not a close and what a forced end can lose. `../d3-abrupt.mjs`: the separate diagnostic of an abrupt end (only with `--diagnostic --abrupt-diagnostic --group abrupt`, never acceptance).
