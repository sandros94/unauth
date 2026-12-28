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

/**
 * A nonempty string. A safe integer is shorthand for its decimal string, so `42` and `"42"`
 * name the same subject. `"042"` is distinct. Both `0` and `-0` mean `"0"`.
 * Use distinct, stable identifiers across all sources of rules and links.
 */
export type Subject = string | number;
/** Seconds since the Unix epoch, including fractional seconds. */
export type Time = number;

/** One assignment or restriction. Applications can extend a rule with their own fields. */
export interface Rule {
  /** These are the only three kinds. */
  kind: "assign" | "exclude" | "deny";
  subject: Subject;
  /** A permission, wildcard or role name. No subtraction syntax. */
  value: string;
  /** Omit or pass `undefined` for the root. */
  place?: PlaceKey | undefined;
  /** Inclusive. */
  notBefore?: Time;
  /** Exclusive. */
  expiresAt?: Time;
}

interface Layer<TRule extends Rule> {
  grants?: never;
  /** Restrictions here also govern all nested branches. Supply an empty list for no local rules. */
  rules: readonly TRule[];
  /**
   * Contributing relationships for assignments in this list only, from member to source.
   * Omit for direct sources. With links, only reachable sources contribute. An empty list
   * leaves only personal assignments. A selected deny applies even without a route to it.
   * Select links for this target and instant. Equal identifiers join within a list.
   * Repeated links and cycles add no authority of their own.
   */
  links?: readonly (readonly [member: Subject, source: Subject])[];
  /** Independent alternatives. A branch can be shared but cannot contain itself, even indirectly. */
  branches?: readonly Branch<TRule>[];
}

/** A branch supplies its own rules and links. Its restrictions never reach siblings or parents. */
export interface Branch<TRule extends Rule = Rule> extends Layer<TRule> {
  subject?: never;
  at?: never;
}

/** Supply all applicable rules, links and branches for the same subject, target and instant. */
export interface Evidence<TRule extends Rule = Rule> extends Layer<TRule> {
  subject: Subject;
  /** Defaults to the current time, sampled once per call, including calls with a list. */
  at?: Time;
}

/** `by` is a surviving assignment or whole-question deny. Grants reconstruct only the model fields. */
export interface Decision<TRule extends Rule = Rule> {
  allowed: boolean;
  by?: TRule;
}

/** The application's declarations. Permissions are the only required member in code. */
export interface CatalogData {
  readonly permissions: readonly Permission[];
  /** Direct arrows, including any explicit shortcuts. */
  readonly implies?: Readonly<Record<Permission, readonly Permission[]>>;
  readonly roles?: Readonly<Record<RoleName, readonly RoleEntry[]>>;
  /** Parents are levels, `/` (root) or `*` (anywhere). Omit for unrestricted keys, use `false` for root only. */
  readonly places?: false | Readonly<Record<string, readonly Level[]>>;
}
