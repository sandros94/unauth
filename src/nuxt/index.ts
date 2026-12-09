import {
  addImports,
  addPlugin,
  addServerHandler,
  addServerImports,
  addServerPlugin,
  addServerTemplate,
  addTemplate,
  addTypeTemplate,
  createResolver,
  defineNuxtModule,
  findPath,
  getLayerDirectories,
  hasNuxtModule,
} from "@nuxt/kit";
import type { NuxtModule } from "@nuxt/schema";
import { resolveConfig } from "./config.ts";
import {
  type ModuleOptions,
  assertModuleKeys,
  resolveRoutes,
  seedRuntimeConfig,
} from "./options.ts";
import { resolvePresets, seedProviders } from "./sign-in.ts";
import {
  augmentations,
  catalogModule,
  configModule,
  presetModule,
  sessionModule,
  browserCatalogDeclaration,
  browserCatalogModule,
  routesDeclaration,
  routesModule,
  serverDeclarations,
} from "./templates.ts";

export type {
  AuthzOptions,
  ClientOptions,
  ExternalSessionOptions,
  GrantsOptions,
  JweSessionOptions,
  ModuleOptions,
  OpaqueSessionOptions,
  SessionOptions,
  SignInOptions,
} from "./options.ts";

/**
 * unauth for Nuxt: the session, the sign-in routes of the presets named in `signIn.providers`,
 * and the signed-in user on the server (`getUser`, `requireUser`, ...) and in the browser
 * (`useUserSession`). With `authz`, authorization on `unauth/z`: `authorize`, `answers` and
 * `could` on the server, `usePermissions` in the browser. Its settings go in `nuxt.config.ts`
 * under `unauth`, plain data checked while Nuxt builds. The functions they call for go in
 * `server/unauth.config.ts`, which the server bundle imports.
 */
const unauthModule: NuxtModule<ModuleOptions> = defineNuxtModule<ModuleOptions>().with({
  meta: { name: "unauth", configKey: "unauth", compatibility: { nuxt: ">=4.7.0" } },
  defaults: {},
  async setup(options, nuxt) {
    const resolver = createResolver(import.meta.url);
    const resolve = (path: string) => resolver.resolve(path);
    assertModuleKeys(options);
    const routes = resolveRoutes(options.routes);
    const otherSessionModule = SESSION_MODULE.names.some((name) => hasNuxtModule(name, nuxt))
      ? SESSION_MODULE.label
      : undefined;
    const config = resolveConfig(
      options,
      otherSessionModule === undefined ? {} : { sessionModule: otherSessionModule },
    );
    const { session, authz } = config;
    const presets = await resolvePresets(config.providers);
    const functionsFile = await findPath(
      getLayerDirectories(nuxt).map((layer) =>
        createResolver(layer.server).resolve("unauth.config"),
      ),
    );
    const local =
      authz !== false && authz.grants !== false && authz.grants.client ? "grants" : "none";
    const fresh = session === false ? "fetched" : "kept";

    Object.assign(nuxt.options.runtimeConfig, {
      unauth: seedRuntimeConfig(nuxt.options.runtimeConfig.unauth, { origin: options.origin }),
      ...(presets.length > 0
        ? { oauth: seedProviders(nuxt.options.runtimeConfig.oauth, presets) }
        : {}),
    });

    addTemplate({
      filename: "unauth/routes.mjs",
      write: true,
      getContents: () => routesModule(routes),
    });
    addTemplate({ filename: "unauth/routes.d.mts", write: true, getContents: routesDeclaration });
    addTemplate({
      filename: "unauth/catalog.mjs",
      write: true,
      getContents: () => browserCatalogModule(authz),
    });
    addTemplate({
      filename: "unauth/catalog.d.mts",
      write: true,
      getContents: browserCatalogDeclaration,
    });

    Object.assign(nuxt.options.alias, {
      "#unauth/types": resolve("./runtime/types"),
      "#unauth/server": resolve("./runtime/server/index"),
      "#unauth/local": resolve(`./runtime/app/_internal/local/${local}`),
      "#unauth/fresh": resolve(`./runtime/app/_internal/fresh/${fresh}`),
    });

    addServerTemplate({
      filename: "#unauth/config",
      getContents: () => configModule(config, { file: functionsFile ?? undefined }),
    });
    addServerTemplate({ filename: "#unauth/catalog", getContents: () => catalogModule(authz) });
    addServerTemplate({
      filename: "#unauth/session",
      getContents: () => sessionModule({ user: resolve("./runtime/server/utils/user") }),
    });
    addTypeTemplate(
      {
        filename: "unauth/server.d.ts",
        getContents: () => serverDeclarations(authz),
      },
      { nuxt: true, nitro: true },
    );
    addTypeTemplate(
      { filename: "unauth/augments.d.ts", getContents: () => augmentations(config) },
      { nuxt: true, nitro: true, shared: true },
    );

    addServerPlugin(resolve("./runtime/server/plugins/config"));
    addServerHandler({ middleware: true, handler: resolve("./runtime/server/middleware") });
    addServerHandler({
      route: `${routes.api}/session`,
      method: "get",
      handler: resolve("./runtime/server/routes/session.get"),
    });
    if (session !== false) {
      addServerHandler({
        route: `${routes.api}/session`,
        method: "delete",
        handler: resolve("./runtime/server/routes/session.delete"),
      });
    }
    if (authz !== false) {
      addServerHandler({
        route: `${routes.api}/answers`,
        method: "post",
        handler: resolve("./runtime/server/routes/answers.post"),
      });
    }
    const runtime = resolve("./runtime/server/_internal/preset");
    for (const preset of presets) {
      const filename = `#unauth/sign-in/${preset.name}`;
      addServerTemplate({ filename, getContents: () => presetModule(preset, { runtime }) });
      addServerHandler({ route: `${routes.signIn}/${preset.name}`, handler: filename });
    }

    const utils = (file: string, names: string[]) =>
      names.map((name) => ({ name, from: resolve(`./runtime/server/utils/${file}`) }));
    const kept = session !== false;
    addServerImports([
      ...utils("user", [
        "getUser",
        "requireUser",
        ...(kept ? ["setUserSession", "clearUserSession"] : []),
        ...(session !== false && session.kind === "opaque" ? ["rotateUserSession"] : []),
      ]),
      ...(kept ? [{ name: "useUnauthSession", from: "#unauth/session" }] : []),
      ...(kept ? utils("sign-in", ["signInHooks"]) : []),
      ...utils("config", ["defineUnauthConfig"]),
      ...utils("errors", ["withUnauthErrors"]),
      ...(authz === false
        ? []
        : utils("authz", ["could", "authorize", "answers", ...(kept ? ["refreshGrants"] : [])])),
    ]);
    if (kept) {
      addImports({ name: "useUserSession", from: resolve("./runtime/app/composables/session") });
    }
    if (authz !== false) {
      addImports({
        name: "usePermissions",
        from: resolve("./runtime/app/composables/permissions"),
      });
    }
    const fetching = resolve("./runtime/app/composables/fetch");
    const gated = ["useAuthFetch", "useAuthAsyncData"];
    addImports(
      [...gated, "unauthFetch", "unauthAsyncData"].map((name) => ({ name, from: fetching })),
    );
    nuxt.options.optimization.keyedComposables.push(
      ...gated.map((name) => ({ name, source: fetching, argumentLength: 3 })),
    );
    addPlugin(resolve("./runtime/app/plugins/session.server"));
    addPlugin(resolve("./runtime/app/plugins/session.client"));
  },
});

export default unauthModule;

/**
 * The module that registers session utils under the names this one uses, by its package name and
 * by the name its own definition gives it.
 */
const SESSION_MODULE = { label: "nuxt-auth-utils", names: ["nuxt-auth-utils", "auth-utils"] };
