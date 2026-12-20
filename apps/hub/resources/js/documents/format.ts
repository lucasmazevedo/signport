/** Sizes in units of 1024, the same base as the upload limit: a file at the limit reads "20 MB", not "21 MB". */
export function formatBytes(bytes: number): string {
  const kib = 1024;
  const mib = kib * kib;
  if (bytes < kib) return `${bytes} B`;
  const [value, unit] = bytes < mib ? [bytes / kib, "KB"] : [bytes / mib, "MB"];
  return `${value
    .toFixed(value < 10 ? 1 : 0)
    .replace(/[.,]0$/, "")
    .replace(".", ",")} ${unit}`;
}

const day = new Intl.DateTimeFormat("pt-BR", {
  day: "2-digit",
  month: "short",
  year: "numeric",
  timeZone: "America/Sao_Paulo",
});
const dayAndTime = new Intl.DateTimeFormat("pt-BR", {
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "America/Sao_Paulo",
});

export function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "—" : day.format(date);
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "—" : dayAndTime.format(date);
}
