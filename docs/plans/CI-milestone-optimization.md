<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Full Milestone CI: where the time goes (proposal only)

Read-only analysis of runs 50568575270 (`d338de9`) and 50596018770 (`aec2a74`), from job timings and log timestamps. No workflow or mutation was changed.

| | 50568575270 | 50596018770 |
|---|---|---|
| whole run | 91 min | 112 min |
| `hub` job (critical path) | 5457 s | 6681 s |
| Pest (1254 / 1275 passed) | 514 s | 625 s |
| baselines + first mutant | 234 s | 307 s |
| mutants | 437 in 4627 s | 449 in 5657 s |
| median / p90 per mutant | 5.6 s / 20.1 s | 7.3 s / 25.9 s |
| `engine` / `desktop (ubuntu)` | 468 s / 953 s | 510 s / 953 s |

**The `hub` job used 111 of its 120 minutes.** MVP-4a and MVP-5 add tests and mutations, so it is likely to time out soon.

Slowest groups in the newer run (time attributed by the gap between result lines): `EngineDispatcher` 694 s (18 mutants), `RequestMaterial` 553 s (**one** mutant), `ConsumeAuthorization` 474 s (31), `DocumentLibrary` 236 s, `IssueAuthorization` 203 s. 29 mutants above 30 s account for about 2100 s.

## Proposal

1. Run Pest and the smoke test in one `hub` job, and mutations in a matrix of 4 shards.
2. `tools/mutate.php` selects shard *k* of *n* by the position of each mutation in its list, so the union is the whole list by construction. A check job fails unless the shards' counts add up to the `--plan` count.
3. Each shard runs the baselines its own mutations need.

**Estimate.** 5657 s of mutants over 4 shards is about 24 min each, plus up to 5 min of baselines and the job setup: a `hub` critical path of roughly **30–35 min** instead of 111, for more total runner minutes (baselines are repeated). It is an estimate from one run; shard imbalance can add up to the longest mutant (about 9 min).

**Isolation per shard.** Its own runner and checkout (`mutate.php` edits sources in place), its own PostgreSQL cluster and recovery cluster, Engine environment, temporary and key directories. No shared cache of databases or state. Shards never share a workspace.

**Cheaper, separate step.** Look at why the single `RequestMaterial` mutant takes 9 minutes (likely a timeout-bound test) without weakening what it proves.
