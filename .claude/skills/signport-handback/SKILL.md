---
name: signport-handback
description: Standard SignPort hand-back format for delegated tasks and stage reports. Use when a SignPort subagent or the orchestrator reports the result of an investigation, review, test task or stage, so findings, evidence and limits are comparable and verifiable.
---

# SignPort hand-back

This skill defines a report format only. It grants no tool, permission or authority, and it does not change what the assignment authorizes.

Report in this order. Write "none" for an empty section; never omit one.

1. **Task ID and role**: the task identifier and your agent role (or "orchestrator").
2. **Authorized scope**: the authorization and scope from the delegation envelope, quoted briefly. State anything you were asked to do that the scope did not permit, and that you did not do it.
3. **Baseline**: the commit SHA you inspected and, if it differs from the envelope, why.
4. **Files inspected**: `path` or `path:start-end`.
5. **Files modified**: only when the assignment authorized edits; otherwise "none".
6. **Commands executed**: each exact command with its exit status, or "none (no shell)". Long output goes to a log file; cite its absolute path.
7. **Findings**: one per line, ranked by severity (critical, high, medium, low, info):
   `ID | severity | path:line | [V] verified or [I] inference | statement | violated invariant | minimal counterexample (inputs and state, then wrong outcome)`.
   [V] needs a quoted source line, a test result or a reproducible command. Everything else is [I].
8. **Regression and test evidence**: tests added or run, with passed/failed/skipped counts; mutations applied, detected and survived.
9. **Assumptions**.
10. **Limitations**: what you could not check and why (missing tool, file, access or time).
11. **Unresolved blockers**: what prevents the next step, and who must decide (maintainer or orchestrator).
12. **Recommended next action**: one or two concrete steps within the current authorization, or the authorization that would be needed.

Rules:
- Distinguish the current state (from Git, GitHub or the envelope) from historical statements in the immutable P1.5 plan.
- Never declare a stage complete. Report only on the acceptance items assigned to you.
- Agreement between agents is not evidence; say what each claim rests on.
- Never include secrets, private keys, real certificate material, JWS capabilities, PINs or personal data. Quote synthetic fixtures by path, not content.
