import { usePage } from "@inertiajs/react";
import type { SharedProps } from "@/lib/types";

/** Paths of the current surface: the Console lives under a prefix when it shares the App's host. */
export function useBase(): string {
  return usePage<SharedProps>().props.basePath;
}
