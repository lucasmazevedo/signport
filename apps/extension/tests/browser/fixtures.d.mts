// SPDX-License-Identifier: GPL-3.0-or-later
export interface Scenario {
  id: string;
  source: string;
  position: "oneshot" | "port-getVersion" | "port-getCapabilities";
  processes: unknown[][];
  texts: Record<string, string>;
  empty: string[];
  trace: string[][];
}
export interface MatrixRow {
  source: string;
  case: string;
  d1: "applicable" | "excluded";
  paths: string[];
  expected?: string;
  reason?: string;
}
export interface Plan {
  scenarios: Scenario[];
  matrix: MatrixRow[];
}
export function buildScenarios(): Plan;
export function counts(plan: Plan): {
  scenarios: number;
  cases: number;
  bySource: Record<string, { cases: number; applicable: number; excluded: number }>;
};
export function fixtureDigests(): Record<string, string>;
export function simulate(processes: unknown[][]): { texts: Record<string, string>; trace: string[][]; empty: string[] };
export const EMPTY: readonly string[];
