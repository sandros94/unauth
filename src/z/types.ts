export type Resource = string;
export type Action = string;
export type Level = string;
/** An unencoded identifier for a place segment. */
export type Value = string;
/** A canonical key, validated when the engine reads it. */
export type PlaceKey = "/" | `/${Level}=${string}`;
/** Two lowercase words separated by a colon. The catalog checks the full grammar. */
export type Permission = `${Resource}:${Action}`;
export type Pattern = Permission | `${Resource}:*` | `*:${Action}` | "*";
/** Letters, digits, hyphens and underscores. Not digits alone or a leading hyphen. */
export type RoleName = string;
/** A pattern or role name. A leading minus subtracts it within this role only. */
export type RoleEntry = string;

/** The application's declarations. Permissions are the only required member in code. */
export interface CatalogData {
  readonly permissions: readonly Permission[];
  /** Direct arrows, including any explicit shortcuts. */
  readonly implies?: Readonly<Record<Permission, readonly Permission[]>>;
  readonly roles?: Readonly<Record<RoleName, readonly RoleEntry[]>>;
  /** Parents are levels, `/` (root) or `*` (anywhere). Omit for unrestricted keys, use `false` for root only. */
  readonly places?: false | Readonly<Record<string, readonly Level[]>>;
}
