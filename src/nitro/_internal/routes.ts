import type { ServerFiles } from "./server.ts";
import { presetFactories } from "../providers.ts";
import type { ConfigPlan } from "./config.ts";

interface Settings {
  origin?: string;
  providers?: Record<string, { clientId?: string; clientSecret?: string }>;
}

export function providerDefaults(settings: Settings, providers: string[]): void {
  settings.origin ??= "";
  settings.providers ??= {};
  for (const name of providers) {
    if (preset(name))
      settings.providers[name] = { clientId: "", clientSecret: "", ...settings.providers[name] };
  }
}

/** Each provider gets one unfiltered route. Only configured preset factories enter the server bundle. */
export function providerRoutes(
  { handlers, virtual }: ServerFiles,
  options: { file: string; signIn: NonNullable<ConfigPlan["signIn"]>; authz: boolean },
): void {
  const { file, signIn, authz } = options;
  for (const name of signIn.providers) {
    const handler = `#unauth/sign-in/${name}`;
    const factory = preset(name);
    virtual[handler] = providerModule(name, { factory, file, account: signIn.account, authz });
    handlers.push({ route: `/auth/${name}`, handler, lazy: true });
  }
}

function preset(name: string) {
  for (const [id, factory] of Object.entries(presetFactories)) if (id === name) return factory;
  return undefined;
}

function providerModule(
  name: string,
  options: { factory?: string; file: string; account: boolean; authz: boolean },
) {
  const { factory, file, account } = options;
  const key = JSON.stringify(name);
  // The config defines #unauth/server. Importing it back into the config would form a cycle.
  const resolveAccount = options.authz
    ? "(event, identity) => signIn.account(event, identity, { authz: server.authz })"
    : "signIn.account";
  return `import config from ${JSON.stringify(file)}
import { defineHandler, key, useRuntimeConfig } from '#unauth/host'
import { providerRoute } from 'unauth/nitro/runtime'
${account ? `import * as server from '#unauth/server'` : ""}
${factory ? `import { ${factory} as preset } from 'unauth/n/providers/${name}'` : ""}
// Single-file builds may load every route at startup. Only this route needs these credentials.
let handle
export default defineHandler(event => (handle ??= createHandler())(event))
function createHandler() {
  const { signIn } = config
  const settings = useRuntimeConfig().unauth
  const registration = signIn.providers[${key}]
  const provider = ${factory ? `preset({ ...registration, ...settings.providers[${key}] })` : "registration"}
  return providerRoute(provider, {
    name: ${key}, origin: signIn.origin ?? settings.origin,
    key: () => key('unauth:flow'),
    redirect: signIn.redirect, fetch: signIn.fetch,
    ${account ? `sessions: server, account: ${resolveAccount}, link: signIn.link, reauthenticate: signIn.reauthenticate` : `onSuccess: signIn.onSuccess`}
  })
}
`;
}
