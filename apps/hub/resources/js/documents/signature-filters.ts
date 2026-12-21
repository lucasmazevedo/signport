import type { SentRow, SignatureRow } from "./types";

export const FILTERS = ["all", "pending", "sent", "processing", "done", "cancelled", "expired", "problem"] as const;
export type Filter = (typeof FILTERS)[number];

export type Item = { kind: "assigned"; row: SignatureRow } | { kind: "sent"; row: SentRow };

const processing = ["received", "processing", "validating", "reconciliation"];
const problem = ["invalid", "not_confirmed"];

/** The one place that says which filter a row belongs to; "sent" is where the person is the sender, whatever the state. */
export function matches(item: Item, filter: Filter): boolean {
  const state = item.row.resultState;
  switch (filter) {
    case "all":
      return true;
    case "sent":
      return item.kind === "sent";
    case "pending":
      return item.kind === "assigned" && state === "awaiting_signature";
    case "processing":
      return processing.includes(state);
    case "done":
      return state === "signed";
    case "cancelled":
      return state === "cancelled";
    case "expired":
      return state === "expired";
    case "problem":
      return problem.includes(state);
  }
}

export function itemsOf(assigned: SignatureRow[], sent: SentRow[]): Item[] {
  return [
    ...assigned.map((row): Item => ({ kind: "assigned", row })),
    ...sent.map((row): Item => ({ kind: "sent", row })),
  ];
}
