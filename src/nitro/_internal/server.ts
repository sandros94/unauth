import type { Nitro } from "nitro/types";
import type { ConfigPlan, SessionPlan } from "./config.ts";
import { providerRoutes } from "./routes.ts";

export interface ServerFiles {
  names: string[];
  virtual: Record<string, string>;
  handlers: { route: string; handler: string; lazy: true }[];
}

/** Generate the runtime and its exported names from the same configuration. */
export function serverFiles(
  file: string,
  plan: ConfigPlan,
  host: string,
  published?: string,
): ServerFiles {
  const { session, authz, signIn } = plan;
  const names: string[] = [];
  const lines = [`import config from ${JSON.stringify(file)}`];
  if (session) {
    const methods = sessionNames(session);
    names.push(...methods);
    lines.push(sessionModule(session, { names: methods, reset: authz?.resolve ?? false }));
  }
  if (authz) {
    names.push("authz");
    const expected = published === undefined ? "" : `, ${JSON.stringify(published)}`;
    const owner = names.includes("sessionRead") ? "session" : "undefined";
    const factory = authz.resolve ? "requestAuthorization" : "authorization";
    const resolvers = authz.resolve ? `, config.authz.resolve, ${owner}` : "";
    lines.push(
      `import { ${factory} } from 'unauth/nitro/runtime'`,
      `const reader = ${factory}(config.authz.catalog${resolvers}${expected})`,
    );
    if (authz.public)
      lines.push(
        `import { publicAuthorization } from 'unauth/nitro/runtime'`,
        `export const authz = publicAuthorization(reader, config.authz.public, ${owner})`,
      );
    else lines.push(`export const authz = reader`);
  }
  const files: ServerFiles = {
    names,
    virtual: {
      "#unauth/host": host,
      "#unauth/server": names.length ? lines.join("\n") : "export {}",
    },
    handlers: [],
  };
  if (signIn) providerRoutes(files, { file, signIn, authz: authz !== undefined });
  return files;
}

export function installServer(nitro: Nitro, files: ServerFiles): void {
  Object.assign(nitro.options.virtual, files.virtual);
  nitro.options.handlers.push(...files.handlers);
}

function sessionNames(plan: SessionPlan) {
  if ("external" in plan) {
    const names = ["session"];
    if (plan.external.includes("read")) names.push("sessionRead", "sessionRequire");
    if (plan.external.includes("create")) names.push("sessionCreate");
    if (plan.external.includes("replace")) names.push("sessionReplace");
    return names;
  }
  return [
    "session",
    "sessionRead",
    "sessionRequire",
    "sessionCreate",
    "sessionUpdate",
    "sessionRotateToken",
    "sessionReplace",
    "sessionClear",
    "sessionPublic",
  ];
}

function sessionModule(plan: SessionPlan, { names, reset }: { names: string[]; reset: boolean }) {
  const lines: string[] = [];
  if ("external" in plan) {
    lines.push(
      `import { externalSessions } from 'unauth/nitro/runtime'`,
      `const actions = externalSessions(config.session.external)`,
    );
  } else {
    lines.push(`import { managedServer } from 'unauth/nitro/runtime'`);
    if (plan.opaque)
      lines.push(
        `import { opaqueSessions } from 'unauth/nitro/runtime'`,
        `const actions = opaqueSessions(config.session)`,
      );
    else
      lines.push(
        `import { sealedSessions } from 'unauth/nitro/runtime'`,
        `import { key } from '#unauth/host'`,
        `const actions = sealedSessions(config.session, () => key('unauth:session'))`,
      );
  }
  if (names.includes("sessionRequire"))
    lines.push(`import { unauthenticated } from '#unauth/host'
import { isUnauthError } from 'unauth/error'
const requireSignedIn = actions.sessionRequire
actions.sessionRequire = async (event) => {
  try { return await requireSignedIn(event) }
  catch (cause) {
    if (!isUnauthError(cause, 'ERR_AUTHN_UNAUTHENTICATED')) throw cause
    throw unauthenticated(cause)
  }
}`);
  // Isolate both checks already pending and checks started before a mutation finished.
  if (reset) {
    const writes = names.filter(
      (name) => !["session", "sessionRead", "sessionRequire", "sessionPublic"].includes(name),
    );
    if (writes.length)
      lines.push(`for (const name of ${JSON.stringify(writes)}) {
  const change = actions[name]
  actions[name] = async (event, ...args) => {
    authz.reset(event)
    try { return await change(event, ...args) }
    finally { authz.reset(event) }
  }
}`);
  }
  if ("external" in plan) {
    const methods = names.slice(1);
    lines.push(
      `export const { ${methods.join(", ")} } = actions`,
      `export const session = { ${methods.map((name) => `${name.charAt(7).toLowerCase()}${name.slice(8)}: ${name}`).join(", ")} }`,
    );
  } else
    lines.push(`export const { ${names.join(", ")} } = managedServer(actions, config.session)`);
  return lines.join("\n");
}

export function declarations(file: string, names: string[], host: "nitro" | "nuxt"): string {
  // Declaration emit needs the public entry points to name inferred results.
  const references = [
    ...(names.includes("authz") ? ["unauth/z"] : []),
    ...(names.length ? ["unauth/nitro/runtime"] : []),
  ]
    .map((entry) => `/// <reference types="${entry}" />\n`)
    .join("");
  const aliases: Record<string, string> = {};
  if (names.includes("sessionRequire")) {
    aliases.UserSession = "Awaited<ReturnType<Server['sessionRequire']>>";
    aliases.User = "UserSession['user']";
    aliases.SessionData = "Required<Extract<UserSession, { data?: unknown }>>['data']";
  }
  if (names.includes("sessionPublic"))
    aliases.PublicSession = "Awaited<ReturnType<Server['sessionPublic']>>";
  const types = Object.entries(aliases).map(([name, value]) => `  export type ${name} = ${value}`);
  return `${references}declare module '#unauth/server' {
  type Config = typeof import(${JSON.stringify(file)}).default
  type Server = import('unauth/${host}/config').ServerFor<Config>
${[...types, ...names.map((name) => `  export const ${name}: Server['${name}']`)].join("\n")}
}
`;
}
