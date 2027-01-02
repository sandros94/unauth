import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { NitroModule } from "nitro/types";
import type { Nuxt, NuxtModule } from "nuxt/schema";
import {
  addImports,
  addPluginTemplate,
  addServerHandler,
  addServerImports,
  addServerPlugin,
  addServerTemplate,
  addTemplate,
  addTypeTemplate,
  addVitePlugin,
  createResolver,
  defineNuxtModule,
  getNitroVersion,
} from "nuxt/kit";
import { configError, isRecord } from "../_internal/shared.ts";
import { type CatalogSource, inspectConfig } from "../nitro/_internal/config.ts";
import { providerDefaults } from "../nitro/_internal/routes.ts";
import { declarations, installServer, serverFiles } from "../nitro/_internal/server.ts";
import { addons, composable, plugin } from "./_internal/access.ts";
import { staticCatalog } from "./_internal/catalog.ts";
import { cookies, renderSession, sessionComposable } from "./_internal/session.ts";
import { sessionFetch } from "./_internal/session-fetch.ts";
import { endpointHandler, sessionEndpoints, type EndpointOptions } from "./_internal/endpoints.ts";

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

export interface ModuleOptions {
  /** Both public modes publish the full vocabulary. Only `all` adds browser checks. Default: `server`. */
  authz?: "server" | "catalog" | "all";
  /** Managed session and logout routes. Set false to disable both, or set owner: 'app' for your own handler. */
  endpoints?: EndpointOptions;
}

/** Generate server utilities, provider routes and an optional public catalog. */
const unauth: NuxtModule<ModuleOptions> = defineNuxtModule<ModuleOptions>({
  meta: {
    name: "unauth",
    configKey: "unauth",
    compatibility: { nuxt: "^4.7.0 || ^5.0.0-alpha.1" },
  },
  async setup({ authz = "server", endpoints }, nuxt) {
    if (authz !== "server" && authz !== "catalog" && authz !== "all")
      throw configError('Set unauth.authz to "server", "catalog" or "all".', {
        prefix: "[unauth/nuxt]",
      });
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

    let input: CatalogSource | undefined;
    const plan = inspectConfig(source, file, {
      onCatalog(value) {
        input = value;
      },
    });

    const routes = sessionEndpoints(plan, endpoints);
    const serverTemplates = resolve(nuxt.options.buildDir, "unauth/server").replaceAll("\\", "/");
    installEndpoints(nuxt, routes, authz === "all" && !!plan.authz?.public);
    const resolver = createResolver(import.meta.url);
    if (plan.session || routes.session) {
      const managed = plan.session !== undefined && !("external" in plan.session);
      nuxt.options.alias["#unauth/session-runtime"] =
        await resolver.resolvePath("./runtime/session");
      const render = addTemplate({
        filename: "unauth/server/render.mjs",
        write: true,
        getContents: () => renderSession(managed, version),
      });
      addServerPlugin(render.dst);
      nuxt.options.alias["#unauth/cookies"] = addTemplate({
        filename: "unauth/cookies.ts",
        write: true,
        getContents: () => cookies,
      }).dst;
      const session = addTemplate({
        filename: "unauth/session.ts",
        write: true,
        getContents: () => sessionComposable(routes.session?.path, authz === "all"),
      });
      addImports({ from: session.dst, name: "useAuthSession" });
      addPluginTemplate({
        filename: "unauth/session-fetch.ts",
        write: true,
        getContents: () => sessionFetch,
      });
    }

    let published: string | undefined;
    if (authz !== "server") {
      if (!input)
        throw configError(`Declare authz.catalog in ${file} before publishing it.`, {
          prefix: "[unauth/nuxt]",
        });
      const catalog = await staticCatalog(input);
      published = catalog.json;
      nuxt.options.watch.push(...catalog.files);
      nuxt.options.alias["#unauth/catalog"] = addTemplate({
        filename: "unauth/catalog.ts",
        write: true,
        getContents: () => catalogModule(catalog.json),
      }).dst;
      addImports({ from: "#unauth/catalog", name: "catalog", as: "authzCatalog" });

      if (authz === "all") {
        nuxt.options.alias["#unauth/access-runtime"] =
          await resolver.resolvePath("./runtime/access");
        const access = addTemplate({
          filename: "unauth/access.ts",
          write: true,
          getContents: () => composable,
        });
        nuxt.options.alias["#unauth/addons"] = addTemplate({
          filename: "unauth/addons.ts",
          write: true,
          getContents: () => addons,
        }).dst;
        addImports({ from: access.dst, name: "useAuthz" });
        addPluginTemplate({ filename: "unauth/plugin.ts", write: true, getContents: () => plugin });
      }
    } else nuxt.options.watch.push(file);

    const files = serverFiles(file, plan, host, published);
    if (nuxt.options.nitro.imports !== false) installServerImports(files.names, version);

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
        resolveId: {
          // Run before Nuxt converts #build imports into virtual module IDs.
          order: "pre",
          handler(id) {
            if (
              /^#unauth\/(?:server|host|sign-in)(?:[/?#]|$)/.test(id) ||
              id.startsWith("#build/unauth/server/") ||
              id.startsWith(`${serverTemplates}/`)
            )
              refuseImport();
          },
        },
        load(id) {
          // Vite has resolved aliases here, including source imports with a ?raw suffix.
          if (id.startsWith(`${serverDir}/`) || id.startsWith(`${serverTemplates}/`))
            refuseImport();
        },
      },
      { prepend: true },
    );
  },
});
export default unauth;

function installServerImports(names: string[], version: 2 | 3) {
  const core = [
    { name: "defineUnauthConfig", from: "unauth/nuxt/config" },
    { name: "isUnauthError", from: "unauth/error" },
  ];

  // Nitro 2 strips .mjs from resolved paths, so TypeScript misses the adjacent .d.mts.
  // Give its declarations a .ts source without changing the runtime imports.
  const typeFrom =
    version === 2
      ? addTemplate({
          filename: "unauth/server/imports.ts",
          write: true,
          getContents: () =>
            core.map(({ name, from }) => `export { ${name} } from '${from}'`).join("\n"),
        }).dst
      : undefined;

  addServerImports([
    ...core.map((entry) => ({ ...entry, typeFrom })),
    ...names
      .filter((name) => /^session[A-Z]/.test(name))
      .map((name) => ({ name, from: "#unauth/server" })),
  ]);
}

function installEndpoints(
  nuxt: Nuxt,
  routes: ReturnType<typeof sessionEndpoints>,
  access: boolean,
) {
  const generated = new Map<string, string>();
  for (const action of ["session", "logout"] as const) {
    const route = routes[action];
    if (route?.owner !== "unauth") continue;
    const handler = addTemplate({
      filename: `unauth/server/${action}.ts`,
      write: true,
      getContents: () => endpointHandler(action, access),
    }).dst;
    generated.set(route.path, handler);
    addServerHandler({ route: route.path, handler, lazy: true });
  }
  if (!generated.size) return;

  // Nuxt emits import('unauth/server/session') without a leading './' for handlers
  // inside buildDir. Resolve these requests only in the generated TypeScript projects.
  nuxt.hook("prepare:types", ({ tsConfig, serverTsConfig }) => {
    for (const project of [tsConfig, serverTsConfig]) {
      const compiler = (project.compilerOptions ??= {});
      const paths = (compiler.paths ??= {});
      paths["unauth/server/*"] = ["./unauth/server/*"];
    }
  });

  // Both builders supply their scanned handlers here. Nuxt only warns on errors thrown
  // inside the route type template, so report duplicates outside template compilation.
  nuxt.hook("ready", () => {
    let conflict: string | undefined;
    nuxt.hook("server:routes", (handlers) => {
      conflict = handlers.find(
        ({ route, handler, middleware }) =>
          route && !middleware && generated.has(route) && generated.get(route) !== handler,
      )?.route;
    });
    nuxt.hook("app:templatesGenerated", () => {
      if (conflict)
        throw configError(
          `Another handler serves ${conflict}. Set owner: "app" or choose a different endpoint path.`,
          { prefix: "[unauth/nuxt]" },
        );
    });
  });
}

function catalogModule(json: string) {
  // A role named __proto__ is data, not an object literal's prototype setter.
  const data = json.replaceAll('"__proto__":', '["__proto__"]:');
  return `export const catalog = ${data} as const
for (const field of Object.values(catalog)) {
  if (typeof field !== 'object') continue
  if (!Array.isArray(field)) for (const list of Object.values(field)) Object.freeze(list)
  Object.freeze(field)
}
Object.freeze(catalog)
`;
}

function refuseImport(): never {
  throw configError(
    "The server directory and generated utilities are server-only. Call a server route or move shared code to shared/.",
    { prefix: "[unauth/nuxt]" },
  );
}
