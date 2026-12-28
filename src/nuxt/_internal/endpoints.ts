import { configError, isRecord } from "../../_internal/shared.ts";
import type { ConfigPlan } from "../../nitro/_internal/config.ts";

interface Endpoint {
  /** App-relative static path. No origin, route parameters, query or fragment. */
  path: string;
  /** `app` uses your route without registering a handler. Only managed sessions support `unauth`. */
  owner: "unauth" | "app";
}

const defaults = { session: "/api/_unauth/session", logout: "/api/_unauth/logout" };
type Action = keyof typeof defaults;
export type EndpointOptions = false | Partial<Record<Action, false | Partial<Endpoint>>>;

function invalid(message: string): never {
  throw configError(message, { prefix: "[unauth/nuxt]" });
}

/** Resolve ownership before registering a server handler or choosing a client URL. */
export function sessionEndpoints(
  plan: ConfigPlan,
  options: EndpointOptions = {},
): Partial<Record<Action, Endpoint>> {
  if (options === false) return {};
  if (!isRecord(options) || Object.keys(options).some((key) => !Object.hasOwn(defaults, key)))
    invalid("Use false or configure session and logout in unauth.endpoints.");

  const managed = plan.session && !("external" in plan.session);
  const paths = new Set(plan.signIn?.providers.map((name) => `/auth/${name}`));
  const result: Partial<Record<Action, Endpoint>> = {};
  for (const action of ["session", "logout"] as const) {
    const input = options[action];
    if (input === false || (input === undefined && !managed)) continue;
    const field = `unauth.endpoints.${action}`;
    if (
      input !== undefined &&
      (!isRecord(input) || Object.keys(input).some((key) => key !== "path" && key !== "owner"))
    )
      invalid(`Use false or configure path and owner in ${field}.`);

    const { owner = "unauth", path = defaults[action] } = input ?? {};
    if (owner !== "app" && (owner !== "unauth" || !managed))
      invalid(
        `Use owner: "app" for your own ${action} route. Only managed sessions support owner: "unauth".`,
      );
    if (typeof path !== "string" || !/^(?:\/[\w-][\w.-]*)+$/.test(path))
      invalid(`Set ${field}.path to a static local path such as "${defaults[action]}".`);
    if (paths.has(path))
      invalid(`Choose a different ${field}.path. Another endpoint uses ${path}.`);
    paths.add(path);
    result[action] = { path, owner };
  }
  return result;
}

/** A real TS handler lets Nuxt infer the public response in both $fetch and useFetch. */
export function endpointHandler(action: Action, access: boolean): string {
  const logout = action === "logout";
  const method = logout ? "POST" : "GET";
  const imports = logout ? "sessionClear" : access ? "sessionPublic, authz" : "sessionPublic";
  const handle = logout
    ? `const origin = event.req.headers.get('origin')
  const site = event.req.headers.get('sec-fetch-site')
  if (origin !== event.url.origin || (site !== null && site !== 'same-origin'))
    throw createError({ status: 403, message: 'Sign out from this site.' })
  await sessionClear(event)
  event.res.status = 204`
    : access
      ? `const view = await sessionPublic(event)
  return { ...view, access: await authz.public(event) }`
      : "return sessionPublic(event)";

  // Nitro 2 can load .nuxt from node_modules/.cache without transpiling TypeScript.
  return `import { createError, defineHandler } from 'nuxt/server'
import { ${imports} } from '#unauth/server'

export default defineHandler(async event => {
  const { res } = event
  const errors = 'errHeaders' in res && res.errHeaders instanceof Headers ? res.errHeaders : undefined
  res.headers.set('cache-control', 'no-store')
  errors?.set('cache-control', 'no-store')
  if (event.req.method !== '${method}') {
    res.headers.set('allow', '${method}')
    errors?.set('allow', '${method}')
    throw createError({ status: 405, message: 'Use ${method} for this endpoint.' })
  }
  ${handle}
})
`;
}
