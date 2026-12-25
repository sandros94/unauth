import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import type { NitroModule } from "nitro/types";
import { configError } from "../_internal/shared.ts";
import { inspectConfig } from "./_internal/config.ts";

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
    const source = await readFile(file, "utf8");
    const { opaque } = inspectConfig(source, file);
    if (!opaque) runtimeConfig.unauth = { secret: "", ...runtimeConfig.unauth };
    virtual["#unauth/server"] = serverModule(file, opaque);
    const dir = join(buildDir, "types");
    await mkdir(dir, { recursive: true });
    await writeFile(
      join(dir, "unauth.d.ts"),
      declarations(relative(dir, file).replaceAll("\\", "/")),
    );
  },
};
export default unauth;

const names = [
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

function serverModule(file: string, opaque: boolean) {
  const carrier = opaque
    ? `import { opaqueSessions } from 'unauth/nitro/runtime'
const actions = opaqueSessions(config.session)`
    : `import { sealedSessions, deriveJWK } from 'unauth/nitro/runtime'
import { useRuntimeConfig } from 'nitro/runtime-config'
const actions = sealedSessions(config.session, () => deriveJWK(useRuntimeConfig().unauth.secret, { info: 'unauth:session' }))`;
  return `import config from ${JSON.stringify(file)}
import { managedServer } from 'unauth/nitro/runtime'
import { HTTPError } from 'nitro'
import { isUnauthError } from 'unauth/error'
${carrier}
const requireSignedIn = actions.sessionRequire
actions.sessionRequire = async (event) => {
  try { return await requireSignedIn(event) }
  catch (cause) {
    if (!isUnauthError(cause, 'ERR_AUTHN_UNAUTHENTICATED')) throw cause
    throw new HTTPError({ status: 401, message: 'Sign in before continuing.', cause })
  }
}
export const { ${names.join(", ")} } = managedServer(actions, config.session)
`;
}

function declarations(file: string) {
  return `declare module '#unauth/server' {
  type Config = typeof import(${JSON.stringify(file)}).default
  type Server = import('unauth/nitro/config').ServerFor<Config>
${names.map((name) => `  export const ${name}: Server['${name}']`).join("\n")}
}
`;
}
