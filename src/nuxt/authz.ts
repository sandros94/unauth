import {
  type Catalog,
  type CatalogData,
  type GrantsPart,
  type PackedCatalog,
  packCatalog,
  placeFits,
  readCatalog,
} from "unauth/z";
import { buildError, durationSeconds, isRecord } from "./options.ts";
import { type ResolvedSession, sessionSeconds } from "./session.ts";

/** The authorization settings once checked against the catalog. */
export interface ResolvedAuthz {
  /** The checked catalog's data, for the generated types. */
  data: CatalogData;
  /** The checked catalog with its compiled form, for the generated modules to unpack. */
  packed: PackedCatalog;
  grants: false | ResolvedGrants;
  /** `grants.clockTolerance`, given to every read of grants: 30 when absent. */
  clockTolerance: number;
  /**
   * The age, in whole seconds, at which the session's grants are issued again: `grants.maxAge`
   * with `session.kind: "opaque"`, the session's `rolling` with `"jwe"`. Absent without grants,
   * and with a `"jwe"` session that does not roll.
   */
  maxAge?: number;
}

/** `authz.grants` with `client.grants`, once their defaults are applied. */
export interface ResolvedGrants {
  /** Absent: the root, unless `grants.bases` is a function. */
  bases?: string[];
  omit: GrantsPart[];
  /** `client.grants`: the browser gets the session's grants. */
  client: boolean;
}

/**
 * `unauth.authz` of `nuxt.config.ts`, `false` without it. The catalog is
 * checked with `readCatalog`, which refuses a broken one with its own
 * `ERR_AUTHZ_CATALOG_INVALID`, then packed. Refused as well: no catalog, `grants` without the
 * module's session, a base that is not a place of the catalog, a `grants.clockTolerance` that is
 * not a whole number of seconds, 0 or more, a `grants.maxAge` with a `"jwe"` session, none with an
 * opaque one, or one that is not a duration of 1 second or more or that is longer than the
 * session's `maxAge`, and `client.grants` without grants.
 */
export function resolveAuthz(
  authz: unknown,
  context: { session: ResolvedSession | false },
): ResolvedAuthz | false {
  if (authz === undefined) return false;
  if (!isRecord(authz)) throw buildError("`authz` must be an object.");
  const unknown = Object.keys(authz).filter((name) => !AUTHZ.includes(name));
  if (unknown.length > 0) {
    throw buildError(`\`authz\` takes catalog, grants and client, got ${unknown.join(", ")}.`);
  }

  const { catalog: data, grants, client } = authz;
  if (data === undefined) throw buildError("`authz` needs a `catalog` to answer from.");
  const catalog = readCatalog(data);
  const sent = resolveClient(client);
  const resolvedGrants = resolveGrants(grants, { catalog, session: context.session, sent });
  const resolved: ResolvedAuthz = {
    data: catalog.data,
    packed: packCatalog(catalog),
    grants: resolvedGrants,
    clockTolerance: 0,
  };
  if (resolvedGrants === false || !isRecord(grants) || context.session === false) return resolved;

  const { clockTolerance = 30, maxAge } = grants;
  if (
    typeof clockTolerance !== "number" ||
    !Number.isSafeInteger(clockTolerance) ||
    clockTolerance < 0
  ) {
    throw buildError(
      `\`authz.grants.clockTolerance\` must be a whole number of seconds, 0 or more, got ${JSON.stringify(clockTolerance)}.`,
    );
  }
  resolved.clockTolerance = clockTolerance;

  const reissued = reissueAge(maxAge, context.session);
  if (reissued !== undefined) resolved.maxAge = reissued;

  return resolved;
}

const AUTHZ: readonly string[] = ["catalog", "grants", "client"];
const GRANTS: readonly string[] = ["bases", "omit", "maxAge", "clockTolerance"];

function resolveGrants(
  grants: unknown,
  context: { catalog: Catalog; session: ResolvedSession | false; sent: boolean | undefined },
): ResolvedAuthz["grants"] {
  if (grants === undefined || grants === false) {
    if (context.sent === true) {
      throw buildError(
        "`authz.client.grants` sends the session's grants: it needs `authz.grants`.",
      );
    }
    return false;
  }
  if (!isRecord(grants)) throw buildError("`authz.grants` must be `false` or an object.");
  if (context.session === false) {
    throw buildError(
      '`authz.grants` are carried in the module\'s session: with `session.kind: "external"` it keeps none.',
    );
  }
  const unknown = Object.keys(grants).filter((name) => !GRANTS.includes(name));
  if (unknown.length > 0) {
    throw buildError(`\`authz.grants\` takes ${GRANTS.join(", ")}, got ${unknown.join(", ")}.`);
  }

  const { bases, omit = [] } = grants;
  if (bases !== undefined && (!Array.isArray(bases) || bases.length === 0)) {
    throw buildError("`authz.grants.bases` must be a list of at least one place.");
  }
  if (bases !== undefined) assertPlaces("authz.grants.bases", bases, context);
  if (!Array.isArray(omit) || !omit.every((part): part is GrantsPart => part === "presets")) {
    throw buildError(
      '`authz.grants.omit` must be a list of parts of grants: `["presets"]` or `[]`.',
    );
  }

  return { ...(bases === undefined ? {} : { bases }), omit, client: context.sent ?? true };
}

/**
 * The age at which the session's grants are issued again: the `rolling` of a `"jwe"` session,
 * which carries them in its cookie and refuses `maxAge`, and `maxAge` of an opaque one, which
 * requires it and never longer than the session's.
 */
function reissueAge(maxAge: unknown, session: ResolvedSession): number | undefined {
  if (session.kind === "jwe") {
    if (maxAge !== undefined) {
      throw buildError(
        '`authz.grants.maxAge` is refused with `session.kind: "jwe"`: its grants live in the cookie, and `session.rolling` issues them again.',
      );
    }
    return session.rolling === undefined
      ? undefined
      : durationSeconds("session.rolling", session.rolling, { least: 1 });
  }

  if (maxAge === undefined) {
    throw buildError(
      '`authz.grants.maxAge` is required with `session.kind: "opaque"`: its token carries no grants, so they need an age at which they are issued again.',
    );
  }
  const seconds = durationSeconds("authz.grants.maxAge", maxAge, { least: 1 });
  const lifetime = sessionSeconds(session);
  if (lifetime !== undefined && seconds > lifetime) {
    throw buildError(
      `\`authz.grants.maxAge\` (${seconds} s) is longer than the session's \`maxAge\` (${lifetime} s): grants never outlive their session.`,
    );
  }

  return seconds;
}

function resolveClient(client: unknown): boolean | undefined {
  if (client === undefined) return undefined;
  if (!isRecord(client) || Object.keys(client).some((name) => name !== "grants")) {
    throw buildError("`authz.client` takes `grants` only.");
  }
  const { grants } = client;
  if (grants !== undefined && typeof grants !== "boolean") {
    throw buildError("`authz.client.grants` must be a boolean.");
  }

  return grants;
}

/** Refuses `values` unless each is a place of the catalog, with `key` named as the setting to fix. */
function assertPlaces(
  key: string,
  values: unknown[],
  context: { catalog: Catalog },
): asserts values is string[] {
  for (const value of values) {
    if (typeof value !== "string" || !placeFits(context.catalog, value)) {
      throw buildError(
        `\`${key}\` names ${JSON.stringify(value)}, which is not a place of the catalog.`,
      );
    }
  }
}
