import { configError, isRecord } from "../../_internal/shared.ts";

/** A supplied view replaces only the initial read of the endpoint it represents. */
export function suppliedView(
  event: { context?: Record<string, unknown> } | undefined,
  path: string | undefined,
  access = false,
): View | undefined {
  const context = event?.context?.unauth;
  if (!isRecord(context) || context.path !== path || context.view === undefined) return undefined;
  return publicView(context.view, access);
}

interface View {
  signedIn: boolean;
  user?: unknown;
  access?: unknown;
}

/** Never serialize an event context or a successful HTML fallback as a session. */
export function publicView(value: unknown, access: boolean): View {
  if (
    !isRecord(value) ||
    !Object.hasOwn(value, "signedIn") ||
    typeof value.signedIn !== "boolean" ||
    (!value.signedIn && value.user !== undefined)
  ) {
    throw configError(
      "Return a public session with a boolean signedIn field and a user only when signed in.",
      { prefix: "[unauth/nuxt]" },
    );
  }
  const result: View = { signedIn: value.signedIn };
  if (value.user !== undefined) result.user = value.user;
  if (access && value.access !== undefined) {
    if (!isRecord(value.access))
      throw configError("Return a public access view or omit access.", { prefix: "[unauth/nuxt]" });
    result.access = value.access;
  }
  return result;
}

interface Destination {
  baseURL?: string;
  redirect?: string;
  credentials?: string;
}

function localPath(value: unknown): boolean {
  return (
    typeof value === "string" &&
    value.startsWith("/") &&
    !value.startsWith("//") &&
    !/[\\\s]/.test(value) &&
    !new URL(value, "https://local.invalid").pathname.startsWith("//")
  );
}

export function localRequest(request: unknown, options: Destination, appBase = "/"): boolean {
  const { baseURL, redirect, credentials } = options;
  return (
    localPath(request) &&
    (!baseURL || baseURL === "/" || (baseURL === appBase && localPath(appBase))) &&
    (!redirect || redirect === "manual") &&
    credentials !== "omit"
  );
}

/** Don't fall through to a request-bound fetcher that might forward the original Cookie. */
export function requireLocalRequest(request: unknown, options: Destination, appBase = "/"): void {
  if (!localRequest(request, options, appBase))
    throw configError(
      "Use a trusted local path, the default base URL and no automatic redirects for session requests.",
      { prefix: "[unauth/nuxt]" },
    );
}

/** Validate the destination before a request-bound fetcher can forward browser credentials. */
export function sessionFetchHeaders(
  route: string,
  baseURL: string,
  headers?: HeadersInit,
  deferred = false,
): Headers {
  requireLocalRequest(route, { baseURL }, baseURL);
  if (deferred)
    throw configError("Call $sessionFetch in a private render or after hydration.", {
      prefix: "[unauth/nuxt]",
    });

  const request = new Headers(headers);
  if (request.has("cookie"))
    throw configError("Let $sessionFetch supply the Cookie header for the current request.", {
      prefix: "[unauth/nuxt]",
    });

  return request;
}

// unjwt reserves only the primary name and canonical chunk numbers 1 through 16.
function member(key: string, name: string) {
  return (
    key === name ||
    (key.startsWith(name + ".") && /^(?:[1-9]|1[0-6])$/.test(key.slice(name.length + 1)))
  );
}

export function cookieHeader(
  original: string,
  name: string,
  read: (key: string) => string | undefined,
): string {
  const pairs = original
    .split(";")
    .map((pair) => pair.trim())
    .filter((pair) => pair && !member(pair.slice(0, pair.indexOf("=")).trim(), name));
  const value = read(name);
  if (value) {
    pairs.push(name + "=" + value);
    const count = Number(/^__chunked__([1-9]|1[0-6])$/.exec(value)?.[1] ?? 0);
    for (let i = 1; i <= count; i++) {
      const key = name + "." + i;
      const chunk = read(key);
      if (chunk) pairs.push(key + "=" + chunk);
    }
  }
  return pairs.join("; ");
}

function belongs(line: string, name: string) {
  const end = line.indexOf("=");
  return end > 0 && member(line.slice(0, end), name);
}

/** Nitro 3 can wrap a rendered response with middleware headers, appending older cookies last. */
export function moveCookies(outer: Headers, inner: Headers, name: string): void {
  if (outer === inner) return;
  const lines = outer.getSetCookie();
  if (!lines.some((line) => belongs(line, name))) {
    // Nuxt 5 can move the cookies before this hook. The outer cache policy still wins.
    if (inner.getSetCookie().some((line) => belongs(line, name)))
      outer.set("cache-control", "no-store");
    return;
  }
  outer.set("cache-control", "no-store");
  outer.delete("set-cookie");
  for (const line of lines) {
    const target = belongs(line, name) ? inner : outer;
    target.append("set-cookie", line);
  }
}

interface ResponseHeaders {
  headers?: Headers;
  errHeaders?: Headers;
  appendHeader?: (key: string, value: string) => unknown;
}

/** Append in issue order so Nuxt's server cookie jar can observe each change. */
export function forwardCookies(res: ResponseHeaders, name: string, lines: readonly string[]): void {
  for (const line of lines) {
    if (!belongs(line, name)) continue;
    if (res.headers?.append) res.headers.append("set-cookie", line);
    else res.appendHeader?.("set-cookie", line);
    if (res.errHeaders && res.errHeaders !== res.headers) res.errHeaders.append("set-cookie", line);
  }
}
