import { createError, type RequestEvent } from "nuxt/server";

export function preventCaching(event: RequestEvent) {
  event.res.headers.set("cache-control", "no-store");
  if ("errHeaders" in event.res && event.res.errHeaders instanceof Headers)
    event.res.errHeaders.set("cache-control", "no-store");
}

export async function readForm(event: RequestEvent) {
  preventCaching(event);
  const { headers, body } = event.req;
  const site = headers.get("sec-fetch-site");
  if (headers.get("origin") !== event.url.origin || (site !== null && site !== "same-origin"))
    throw createError({ status: 403, message: "Submit the form from this site." });
  if (!body || headers.get("content-type")?.split(";")[0] !== "application/json")
    throw createError({ status: 400, message: "Send a JSON object." });

  const reader = body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    bytes += value.length;
    if (bytes > 65536) {
      await reader.cancel();
      throw createError({ status: 413, message: "Keep the request under 64 KiB." });
    }
    text += decoder.decode(value, { stream: true });
  }

  let fields: unknown;
  try {
    fields = JSON.parse(text + decoder.decode());
  } catch {
    throw createError({ status: 400, message: "Send valid JSON." });
  }
  if (!fields || typeof fields !== "object" || Array.isArray(fields))
    throw invalidInput("Send a JSON object.");
  return fields as Record<string, unknown>;
}

export function requireText(value: unknown, max = 64) {
  if (
    typeof value !== "string" ||
    !value ||
    value.length > max ||
    value.includes("\0") ||
    !value.isWellFormed()
  )
    throw invalidInput(`Enter 1 to ${max} characters.`);
  return value;
}

export function invalidInput(message: string) {
  return createError({ status: 422, message });
}

export function forbidden() {
  return createError({
    status: 403,
    message: "You can't do that here. Refresh to see your current access.",
  });
}
