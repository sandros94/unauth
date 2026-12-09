export function toFailureMessage(error: unknown): string {
  const failure: { statusCode?: unknown; data?: { message?: unknown } } =
    typeof error === "object" && error !== null ? error : {};
  const status = typeof failure.statusCode === "number" ? failure.statusCode : 0;
  const message = failure.data?.message;

  if (status === 403) return "You may not do this here. Reload the page to see what you may do.";
  if (status === 401 && message === undefined) return "Your session has ended. Sign in again.";
  if (status >= 400 && status < 500 && typeof message === "string") return message;
  return "Something went wrong. Try again.";
}
