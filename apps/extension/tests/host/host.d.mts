// SPDX-License-Identifier: GPL-3.0-or-later
export const FIXTURE_ID: string;
export const VERSION: object;
export const CAPABILITIES: object;
export const LIMIT: number;
export const STDERR: Readonly<{ oversized: string; truncated: string }>;
export function frame(message: unknown): Buffer;
export function adapt(response: unknown, requestId: string): unknown;
export function answer(step: unknown, request: unknown): Buffer | null;
export function parse(body: Buffer): unknown;
