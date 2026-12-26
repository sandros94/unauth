import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { NitroConfig, NitroModule } from "nitro/types";
import type { NuxtModule } from "nuxt/schema";
import {
  addServerHandler,
  addServerTemplate,
  addTypeTemplate,
  addVitePlugin,
  defineNuxtModule,
  getNitroVersion,
} from "nuxt/kit";
import { configError, isRecord } from "../_internal/shared.ts";
import { inspectConfig } from "../nitro/_internal/config.ts";
import { providerDefaults } from "../nitro/_internal/routes.ts";
import { declarations, installServer, serverFiles } from "../nitro/_internal/server.ts";

const host = `import { createError, deriveSecret } from 'nuxt/server'
import { base64UrlStringify } from 'unauth/utils'
export { defineHandler, useRuntimeConfig } from 'nuxt/server'
export async function key(purpose) {
  const hex = await deriveSecret(purpose)
  const bytes = Uint8Array.from(hex.match(/../g), pair => Number.parseInt(pair, 16))
  return { kty: 'oct', k: base64UrlStringify(bytes), alg: 'A256GCM' }
}
export const unauthenticated = cause => createError({ status: 401, message: 'Sign in before continuing.', cause })
`;

/** Generate server utilities and provider routes for the builder selected by Nuxt. */
const unauth: NuxtModule = defineNuxtModule({
  meta: { name: "unauth", compatibility: { nuxt: "^4.7.0 || ^5.0.0-alpha.1" } },
  async setup(_, nuxt) {
    const version = getNitroVersion(nuxt);
    if (version !== 2 && version !== 3)
      throw configError("Select Nuxt's Nitro 2 or Nitro 3 server builder.", {
        prefix: "[unauth/nuxt]",
      });
    const file = resolve(nuxt.options.serverDir, "unauth.config.ts").replaceAll("\\", "/");
    const source = await readFile(file, "utf8").catch((cause: unknown) => {
      throw configError(
        `Cannot read ${file}. Define the configuration in Nuxt's server directory.`,
        {
          prefix: "[unauth/nuxt]",
          cause,
        },
      );
    });
    const plan = inspectConfig(source, file);
    // Adding or removing capabilities changes route registration and declarations together.
    nuxt.options.watch.push(file);
    const files = serverFiles(file, plan, host);
    if (plan.signIn) {
      const settings = (nuxt.options.runtimeConfig.unauth ??= {});
      if (!isRecord(settings))
        throw configError("Use an object for runtimeConfig.unauth.", { prefix: "[unauth/nuxt]" });
      providerDefaults(settings, plan.signIn.providers);
    }

    if (version === 3) {
      const integration: NitroModule = {
        name: "unauth",
        setup: (nitro) => installServer(nitro, files),
      };
      const options: typeof nuxt.options.nitro & Pick<NitroConfig, "modules"> = nuxt.options.nitro;
      options.modules = [...(options.modules ?? []), integration];
    } else {
      for (const [filename, code] of Object.entries(files.virtual))
        addServerTemplate({ filename, getContents: () => code });
      for (const handler of files.handlers) addServerHandler(handler);
    }

    // Nuxt infers $fetch from the server route source, even in the Vue TypeScript project.
    addTypeTemplate(
      {
        filename: "types/unauth.d.ts",
        getContents: () => declarations("#server/unauth.config", files.names, "nuxt"),
      },
      { nuxt: true, nitro: true },
    );
    addVitePlugin(
      {
        name: "unauth:server-only",
        enforce: "pre",
        resolveId(id) {
          if (/^#unauth\/(?:server|host|sign-in)(?:[/?#]|$)/.test(id)) refuseImport();
        },
        load(id) {
          if (id.split("?", 1)[0] === file) refuseImport();
        },
      },
      { prepend: true },
    );
  },
});
export default unauth;

function refuseImport(): never {
  throw configError(
    "The unauth configuration and generated utilities are server-only. Call a server route from your Vue app.",
    { prefix: "[unauth/nuxt]" },
  );
}
