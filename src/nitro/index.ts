import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import type { NitroModule } from "nitro/types";
import { configError } from "../_internal/shared.ts";
import { inspectConfig, type SessionPlan } from "./_internal/config.ts";
import { registerProviders } from "./_internal/routes.ts";

/** Register `#unauth/server` from the configuration in Nitro's server directory. */
const unauth: NitroModule = {
  name: "unauth",
  async setup(nitro) {
    const { serverDir, buildDir, virtual, runtimeConfig } = nitro.options;
    if (!serverDir)
      throw configError("Set serverDir to the directory containing unauth.config.ts.", {
        prefix: "[unauth/nitro]",
      });
    const file = join(serverDir, "unauth.config.ts");
    const { session: plan, signIn, authz } = inspectConfig(await readFile(file, "utf8"), file);
    if (signIn || (plan && "opaque" in plan && !plan.opaque))
      runtimeConfig.unauth = { secret: "", ...runtimeConfig.unauth };
    if (signIn) registerProviders(nitro, { file, signIn });

    const names: string[] = [];
    const lines = [`import config from ${JSON.stringify(file)}`];
    if (plan) {
      const methods = sessionNames(plan);
      names.push(...methods);
      lines.push(sessionModule(plan, { names: methods }));
    }
    if (authz) {
      names.push("authz");
      lines.push(
        `import { authorization } from 'unauth/nitro/runtime'`,
        `export const authz = authorization(config.authz.catalog)`,
      );
    }
    virtual["#unauth/server"] = names.length ? lines.join("\n") : "export {}";

    const dir = join(buildDir, "types");
    await mkdir(dir, { recursive: true });
    await writeFile(
      join(dir, "unauth.d.ts"),
      declarations(relative(dir, file).replaceAll("\\", "/"), names),
    );
  },
};
export default unauth;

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

function sessionModule(plan: SessionPlan, { names }: { names: string[] }) {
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
        `import { sealedSessions, deriveJWK } from 'unauth/nitro/runtime'`,
        `import { useRuntimeConfig } from 'nitro/runtime-config'`,
        `const actions = sealedSessions(config.session, () => deriveJWK(useRuntimeConfig().unauth.secret, { info: 'unauth:session' }))`,
      );
  }
  if (names.includes("sessionRequire"))
    lines.push(`import { HTTPError } from 'nitro'
import { isUnauthError } from 'unauth/error'
const requireSignedIn = actions.sessionRequire
actions.sessionRequire = async (event) => {
  try { return await requireSignedIn(event) }
  catch (cause) {
    if (!isUnauthError(cause, 'ERR_AUTHN_UNAUTHENTICATED')) throw cause
    throw new HTTPError({ status: 401, message: 'Sign in before continuing.', cause })
  }
}`);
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

function declarations(file: string, names: string[]) {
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
  type Server = import('unauth/nitro/config').ServerFor<Config>
${[...types, ...names.map((name) => `  export const ${name}: Server['${name}']`)].join("\n")}
}
`;
}
