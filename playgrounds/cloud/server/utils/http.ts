import { type RequestEvent, createError, readBody } from "nuxt/server";

export async function readFields<const TName extends string>(
  event: RequestEvent,
  names: readonly TName[],
): Promise<Record<TName, string> & Record<string, unknown>> {
  const body: unknown = await readBody(event);
  if (!isRecord(body) || !hasFields(body, names)) throw badRequest(names);

  return body;
}

export function notFound(message: string): Error {
  return createError({ status: 404, statusText: "Not Found", message });
}

export function forbidden(message: string): Error {
  return createError({ status: 403, statusText: "Forbidden", message });
}

export function unprocessable(message: string, data?: unknown): Error {
  return createError({ status: 422, statusText: "Unprocessable Content", message, data });
}

function badRequest(names: readonly string[]): Error {
  return createError({
    status: 400,
    statusText: "Bad Request",
    message: `The body must hold ${names.join(", ")}, each a non-empty string.`,
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasFields<TName extends string>(
  body: Record<string, unknown>,
  names: readonly TName[],
): body is Record<string, unknown> & Record<TName, string> {
  return names.every((name) => typeof body[name] === "string" && body[name] !== "");
}
