import { type ResolvedAuthz, resolveAuthz } from "./authz.ts";
import { buildError, isData, isRecord } from "./options.ts";
import { type ResolvedSession, resolveSession } from "./session.ts";
import { resolveProviders } from "./sign-in.ts";

/** What the build learns from the auth settings of `unauth` in `nuxt.config.ts`. */
export interface ResolvedConfig {
  /** `false` with `session.kind: "external"`: the module keeps no session. */
  session: ResolvedSession | false;
  authz: ResolvedAuthz | false;
  /** `signIn.providers`, empty without any. */
  providers: Record<string, true | Record<string, unknown>>;
}

/**
 * The auth settings of `unauth` in `nuxt.config.ts`, checked. They must be plain data: a function
 * goes in `server/unauth.config.ts`. With `context.sessionModule`, another installed module that
 * registers the same session utils, `session.kind` must be written.
 */
export function resolveConfig(
  options: { signIn?: unknown; session?: unknown; authz?: unknown },
  context: { sessionModule?: string },
): ResolvedConfig {
  const { signIn, session, authz } = options;
  const { sessionModule } = context;
  for (const [key, value] of Object.entries({ signIn, session, authz })) {
    const at = notDataAt(value, `unauth.${key}`);
    if (at !== undefined) {
      throw buildError(
        `\`${at}\` in nuxt.config.ts must be plain data: functions go in server/unauth.config.ts.`,
      );
    }
  }
  if (sessionModule !== undefined && !(isRecord(session) && "kind" in session)) {
    throw buildError(
      `\`${sessionModule}\` is installed and registers the same session utils: write \`unauth.session.kind\` in nuxt.config.ts to say which of the two keeps the session.`,
    );
  }

  const resolvedSession = resolveSession(session);
  const providers = resolveProviders(signIn);
  if (resolvedSession === false && Object.keys(providers).length > 0) {
    throw buildError(
      "`signIn.providers` sign in to the module's session: with `session.kind: \"external\"` the sign-in is the application's own.",
    );
  }

  return {
    session: resolvedSession,
    authz: resolveAuthz(authz, { session: resolvedSession }),
    providers,
  };
}

/** The path of the first member of `value` that JSON does not carry, `undefined` when none. */
function notDataAt(value: unknown, at: string): string | undefined {
  if (value === undefined) return undefined;
  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) {
      if (item === undefined) return `${at}[${index}]`;
      const found = notDataAt(item, `${at}[${index}]`);
      if (found !== undefined) return found;
    }
    return undefined;
  }
  if (isRecord(value) && Object.getPrototypeOf(value) === Object.prototype) {
    for (const [key, member] of Object.entries(value)) {
      const found = notDataAt(member, `${at}.${key}`);
      if (found !== undefined) return found;
    }
    return undefined;
  }

  return isData(value) ? undefined : at;
}
