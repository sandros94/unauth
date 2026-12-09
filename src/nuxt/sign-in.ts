import { buildError, isData, isRecord } from "./options.ts";

/** A preset named in `signIn.providers`, resolved against `unauth/n/providers`. */
export interface ResolvedPreset {
  /** The preset's file name, also its route's last segment. */
  name: string;
  /** Its key under `runtimeConfig.oauth`: the name in camelCase. */
  key: string;
  /** The `define<X>Handler` it exports. */
  handler: string;
  /** The names of the provider's own options, as that handler carries them. */
  keys: string[];
  /** The static options of `signIn.providers`. */
  options: Record<string, unknown>;
}

/**
 * `signIn.providers` of `unauth` in `nuxt.config.ts`: each `true` or an object of plain data.
 * Empty when absent.
 */
export function resolveProviders(signIn: unknown): Record<string, true | Record<string, unknown>> {
  if (signIn === undefined) return {};
  if (!isRecord(signIn) || Object.keys(signIn).some((name) => name !== "providers")) {
    throw buildError("`signIn` takes `providers` only.");
  }
  const { providers = {} } = signIn;
  if (!isRecord(providers)) throw buildError("`signIn.providers` must be an object of presets.");
  const resolved: Record<string, true | Record<string, unknown>> = {};
  for (const [name, value] of Object.entries(providers)) {
    if (value !== true && !(isRecord(value) && isData(value))) {
      throw buildError(
        `\`signIn.providers.${name}\` must be \`true\` or an object of plain data: secrets go in runtimeConfig.`,
      );
    }
    resolved[name] = value;
  }
  return resolved;
}

/**
 * The presets `providers` names, each resolved to the handler its `unauth/n/providers` file
 * exports. Refused for a name that is no preset.
 */
export async function resolvePresets(
  providers: Record<string, true | Record<string, unknown>>,
): Promise<ResolvedPreset[]> {
  const presets: ResolvedPreset[] = [];
  for (const [name, value] of Object.entries(providers)) {
    presets.push({
      name,
      key: name.replace(/-([a-z\d])/g, (_, letter: string) => letter.toUpperCase()),
      ...(await presetHandler(name)),
      options: value === true ? {} : value,
    });
  }
  return presets;
}

/**
 * `runtimeConfig.oauth` with every option of each preset declared, empty, under what is already
 * set there, so that each option has its `NUXT_OAUTH_<NAME>_<OPTION>` variable.
 */
export function seedProviders(
  current: unknown,
  presets: readonly ResolvedPreset[],
): Record<string, unknown> {
  const oauth = isRecord(current) ? current : {};
  const seeded: Record<string, unknown> = { ...oauth };
  for (const { key, keys } of presets) {
    const own = oauth[key];
    seeded[key] = {
      ...Object.fromEntries(keys.map((name) => [name, ""])),
      ...(isRecord(own) ? own : {}),
    };
  }
  return seeded;
}

const PRESET = /^[a-z][a-z\d]*(-[a-z\d]+)*$/;
const HANDLER = /^define\w+Handler$/;

async function presetHandler(name: string): Promise<{ handler: string; keys: string[] }> {
  let exports: Record<string, unknown> | undefined;
  let cause: unknown;
  if (PRESET.test(name)) {
    try {
      exports = await import(`unauth/n/providers/${name}`);
    } catch (error) {
      cause = error;
    }
  }
  const handler = exports && Object.keys(exports).find((key) => HANDLER.test(key));
  const define: unknown = handler === undefined ? undefined : exports?.[handler];
  const keys: unknown = typeof define === "function" ? Reflect.get(define, "keys") : undefined;
  if (handler === undefined || !isNames(keys)) {
    throw buildError(
      `\`signIn.providers.${name}\` names no preset: the names are the files of \`unauth/n/providers\`, such as "github".`,
      cause,
    );
  }
  return { handler, keys };
}

function isNames(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((name) => typeof name === "string");
}
