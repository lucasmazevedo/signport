// SPDX-License-Identifier: GPL-3.0-or-later
export interface GoldenLine {
  name: string;
  response: { protocol: number; requestId: string | null; success: boolean; result?: unknown };
}
export function goldenLines(file: string): GoldenLine[];
