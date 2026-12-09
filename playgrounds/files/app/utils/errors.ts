export function toErrorMessage(error: unknown): string {
  const failure = isRecord(error) ? error : {};
  const body = isRecord(failure.data) ? failure.data : {};
  const status = typeof failure.statusCode === "number" ? failure.statusCode : 500;
  const message = typeof body.message === "string" ? body.message : failure.message;
  const statusText = body.statusMessage ?? failure.statusMessage;
  const details = isRecord(body.data) ? body.data : body;
  const issues = Array.isArray(details.issues) ? details.issues : [];

  if (status === 401) return "Your session ended. Sign in again.";
  if (status < 500 && typeof message === "string" && message !== statusText) {
    return [message, ...issues.flatMap(toIssueMessage)].join(" ");
  }
  if (status === 403) return "You don't have permission for this.";
  if (status === 404) return "This no longer exists.";

  return "Something went wrong. Try again.";
}

function toIssueMessage(issue: unknown): string[] {
  return isRecord(issue) && typeof issue.message === "string" ? [issue.message] : [];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
