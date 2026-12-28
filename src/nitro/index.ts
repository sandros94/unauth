import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import type { NitroModule } from "nitro/types";
import { configError } from "../_internal/shared.ts";
import { inspectConfig } from "./_internal/config.ts";
import { providerDefaults } from "./_internal/routes.ts";
import { declarations, installServer, serverFiles } from "./_internal/server.ts";

const host = `import { HTTPError } from 'nitro'
import { useRuntimeConfig } from 'nitro/runtime-config'
import { deriveJWK } from 'unauth/nitro/runtime'
export { defineHandler } from 'nitro'
export { useRuntimeConfig }
export const key = info => deriveJWK(useRuntimeConfig().unauth.secret, { info })
export const unauthenticated = cause => new HTTPError({ status: 401, message: 'Sign in before continuing.', cause })
`;

/** Register `#unauth/server` from the configuration in Nitro's server directory. */
const unauth: NitroModule = {
  name: "unauth",
  async setup(nitro) {
    const { serverDir, buildDir, runtimeConfig } = nitro.options;
    if (!serverDir)
      throw configError("Set serverDir to the directory containing unauth.config.ts.", {
        prefix: "[unauth/nitro]",
      });
    const file = join(serverDir, "unauth.config.ts");
    const plan = inspectConfig(await readFile(file, "utf8"), file);
    const { session, signIn } = plan;
    if (signIn || (session && "opaque" in session && !session.opaque))
      runtimeConfig.unauth = { secret: "", ...runtimeConfig.unauth };
    if (signIn) providerDefaults(runtimeConfig.unauth, signIn.providers);

    const files = serverFiles(file, plan, host);
    installServer(nitro, files);
    const dir = join(buildDir, "types");
    await mkdir(dir, { recursive: true });
    await writeFile(
      join(dir, "unauth.d.ts"),
      declarations(relative(dir, file).replaceAll("\\", "/"), files.names, "nitro"),
    );
  },
};
export default unauth;
