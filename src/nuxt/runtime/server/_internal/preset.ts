import {
  type EventHandler,
  type RequestEvent,
  defineEventHandler,
  useRuntimeConfig,
} from "nuxt/server";
import { signInHooks } from "../utils/sign-in.ts";
import { answered } from "./errors.ts";

/** A preset's `define<X>Handler`, as the generated route hands it over. */
export type PresetDefine = (
  options: Record<string, unknown>,
) => (event: RequestEvent) => Promise<unknown>;

/**
 * The sign-in route of a preset: its `define<X>Handler` over the static `options` from
 * `signIn.providers`, then the non-empty values `runtimeConfig.oauth[key]` holds for the
 * provider's own options, `keys`, then {@link signInHooks}. Defined on the first request: a
 * refusal of the definition is answered as an HTTP error and tried again on the next one.
 */
export function presetRoute(
  define: PresetDefine,
  context: { key: string; keys: readonly string[]; options: Record<string, unknown> },
): EventHandler<Promise<unknown>> {
  let handler: ((event: RequestEvent) => Promise<unknown>) | undefined;
  return defineEventHandler((event) =>
    answered(() => {
      handler ??= define({
        ...context.options,
        ...settingsOf(context),
        ...signInHooks(),
      });
      return handler(event);
    }),
  );
}

function settingsOf(context: { key: string; keys: readonly string[] }): Record<string, unknown> {
  const oauth: unknown = useRuntimeConfig().oauth;
  const settings: unknown =
    typeof oauth === "object" && oauth !== null ? Reflect.get(oauth, context.key) : undefined;
  if (typeof settings !== "object" || settings === null) return {};
  const given: Record<string, unknown> = {};
  for (const name of context.keys) {
    const value: unknown = Reflect.get(settings, name);
    if (value !== undefined && value !== "") given[name] = value;
  }
  return given;
}
