const FALLBACK = "Something went wrong. Try again.";

export function toErrorMessage(error: unknown): string {
  if (typeof error !== "object" || error === null) return FALLBACK;
  const status = "status" in error ? error.status : undefined;
  const data = "data" in error ? error.data : undefined;

  if (status === 403) return "You may not do this.";
  if (typeof status !== "number" || status >= 500) return FALLBACK;
  if (typeof data !== "object" || data === null || !("message" in data)) return FALLBACK;

  return typeof data.message === "string" ? data.message : FALLBACK;
}
