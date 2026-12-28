import { type H3Event, HTTPError, getRouterParam, readBody as readRequestBody } from "h3";

export type Body = Readonly<Record<string, unknown>>;

export function param(event: H3Event, name: string): string {
  const value = getRouterParam(event, name);
  if (!value || value.length > 128) throw new HTTPError({ status: 404, message: "Not found." });
  return value;
}

export async function readBody(event: H3Event): Promise<Body> {
  const body: unknown = await readRequestBody(event, { type: "json" });
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new HTTPError({ status: 400, message: "Send a JSON object." });
  }

  return Object.fromEntries(Object.entries(body));
}

export function textOf(body: Body, name: string): string {
  const value = body[name];
  if (typeof value !== "string" || !value || !value.isWellFormed() || value.includes("\0")) {
    throw new HTTPError({ status: 400, message: `Supply nonempty text for "${name}".` });
  }

  return value;
}

export function forbidden(message = "You can't make this change."): HTTPError {
  return new HTTPError({ status: 403, message });
}
