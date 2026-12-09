import type { Catalog } from "unauth/z";
import { authz } from "#unauth/config";
import { catalog, clockTolerance, maxAge } from "#unauth/catalog";
import type { Permission, Preset } from "#unauth/types";
import { configError } from "./errors.ts";

/** The authorization the build resolved: the catalog and the grants settings. */
export interface AuthzSettings {
  catalog: Catalog<Permission, Preset>;
  grants: Exclude<typeof authz, false>["grants"];
  /** Given to every read of grants. */
  clockTolerance: number;
  /**
   * The age, in whole seconds, at which the session's grants are issued again: `grants.maxAge` of
   * an opaque session, the `rolling` of a `jwe` one. Absent: only a sign-in, a roll or the
   * application issues them.
   */
  maxAge: number | undefined;
}

/**
 * The authorization of this application.
 * @throws `ERR_UNAUTH_CONFIG_INVALID` when it has no `authz`, for a helper of authorization
 * imported from `#unauth/server` all the same.
 */
export function authzSettings(): AuthzSettings {
  const checked: Catalog<Permission, Preset> | null = catalog;
  if (authz === false || checked === null) {
    throw configError("Authorization needs `unauth.authz` in nuxt.config.ts.");
  }

  return { catalog: checked, grants: authz.grants, clockTolerance, maxAge };
}
