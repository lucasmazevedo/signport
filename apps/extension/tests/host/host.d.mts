// SPDX-License-Identifier: GPL-3.0-or-later
export const FIXTURE_ID: string;
export const VERSION: object;
export const CAPABILITIES: object;
export const LIMIT: number;
export const STDERR: Readonly<{ oversized: string; truncated: string }>;
export function frame(message: unknown): Buffer;
export function adapt(response: unknown, requestId: string): unknown;
export function answer(
  step: unknown,
  request: unknown,
  world?: { dual: boolean; trust: Record<string, string>; changed?: boolean },
): Buffer | null;
export function parse(body: Buffer): unknown;
export const VERSION_DUAL: object;
export const CAPABILITIES_2: object;
export function answer2(
  step: unknown,
  request: unknown,
  world: { dual: boolean; trust: Record<string, string>; changed?: boolean },
): Buffer | null;
