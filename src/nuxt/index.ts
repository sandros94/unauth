import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { NitroModule } from "nitro/types";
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
    const serverDir = resolve(nuxt.options.serverDir).replaceAll("\\", "/");
    const file = `${serverDir}/unauth.config.ts`;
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
      // The app's generated runtime types describe the result, not these initial defaults.
      const runtime: Record<string, unknown> = nuxt.options.runtimeConfig;
      const settings = (runtime.unauth ??= {});
      if (!isRecord(settings))
        throw configError("Use an object for runtimeConfig.unauth.", { prefix: "[unauth/nuxt]" });
      providerDefaults(settings, plan.signIn.providers);
    }

    if (version === 3) {
      const integration: NitroModule = {
        name: "unauth",
        setup: (nitro) => installServer(nitro, files),
      };
      // getNitroVersion narrows the builder at runtime, not Nuxt's ambient Nitro types.
      const options = nuxt.options.nitro;
      const modules = "modules" in options ? options.modules : undefined;
      if (modules !== undefined && !Array.isArray(modules))
        throw configError("Use an array for nitro.modules.", { prefix: "[unauth/nuxt]" });
      Object.assign(options, { modules: [...(modules ?? []), integration] });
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
          // Vite has resolved aliases here, including source imports with a ?raw suffix.
          if (id.startsWith(`${serverDir}/`)) refuseImport();
        },
      },
      { prepend: true },
    );
  },
});
export default unauth;

function refuseImport(): never {
  throw configError(
    "The server directory and generated utilities are server-only. Call a server route or move shared code to shared/.",
    { prefix: "[unauth/nuxt]" },
  );
}
