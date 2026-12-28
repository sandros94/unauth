import { isRecord } from "../_internal/shared.ts";
import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { orderDependencies } from "./_internal/dependencies.ts";
import { malformed, refuse } from "./_internal/refuse.ts";
import { isPattern, isPermission, isRoleName } from "./_internal/vocabulary.ts";
import { checkKey } from "./place.ts";
import { type QuestionInput, checkPermission } from "./question.ts";
import { checkFields, knownValue, rulePlace, subjectKey } from "./rules.ts";
import type { Branch, Evidence, Permission, PlaceKey, Rule, Subject, Time } from "./types.ts";

const kinds = ["assign", "exclude", "deny"] as const;

/** A permission request at any place, or a list of permission requests paired with places. */
export type GrantCoverage<P extends Permission = Permission> =
  | QuestionInput<P>
  | readonly ({ permissions: QuestionInput<P> } & (
      | { target: PlaceKey; subtree?: never }
      | { subtree: PlaceKey; target?: never }
    ))[];

/** A JSON snapshot. Keep it in a trusted carrier bound to the subject. Indices are local to this object. */
export interface Grants {
  readonly v: 1;
  /** Other subjects, numbered from one. Issuers write strings. Readers also accept safe integer shorthand. */
  readonly s: readonly Subject[];
  /** Values as written, including roles, wildcards and permission coverage. */
  readonly k: readonly string[];
  /** Children precede their parents. The last layer is the root. */
  readonly b: readonly GrantLayer[];
  /** Omission leaves coverage unrestricted. An empty list covers nothing. */
  readonly c?: readonly (readonly [
    permissions: readonly number[],
    place?: PlaceKey,
    descendants?: 1,
  ])[];
  /** Informational only. The application can add these optional NumericDate claims before transport. */
  readonly iat?: Time;
  /** Earliest acceptable evaluation time, inclusive. */
  readonly nbf?: Time;
  /** End of validity, exclusive. */
  readonly exp?: Time;
}

interface GrantSource {
  grants: Grants;
  rules?: never;
  links?: never;
  branches?: never;
}

/** Use the subject from the authenticated binding, never one chosen by the requester. */
export interface GrantEvidence extends GrantSource {
  subject: Subject;
  at?: Time;
}

/** A direct layer with optional grant branches. Every snapshot must cover the question. */
export interface MixedEvidence<TRule extends Rule = Rule> extends Omit<
  Evidence<TRule>,
  "branches"
> {
  /** Each snapshot supplies one independent branch under the enclosing restrictions. */
  branches?: readonly MixedBranch<TRule>[];
}

type MixedBranch<TRule extends Rule> = (
  | Omit<MixedEvidence<TRule>, "subject" | "at">
  | GrantSource
) & {
  subject?: never;
  at?: never;
};

type Item = [value: number, kind: number, source: number, end?: Time | null, start?: Time];
interface GrantLayer {
  readonly r: Readonly<Record<string, readonly Readonly<Item>[]>>;
  readonly l?: readonly (readonly [member: number, source: number])[];
  readonly b?: readonly number[];
}

type Input = Evidence | Branch;

export function issue(catalog: Catalog, evidence: Evidence, coverage?: GrantCoverage): Grants {
  const subject = subjectKey(evidence?.subject);
  const sources = new Map<string, number>([[subject, 0]]);
  const s: string[] = [];
  function source(id: Subject): number {
    const key = subjectKey(id);
    const found = sources.get(key);
    if (found !== undefined) return found;
    const position = s.push(key);
    sources.set(key, position);
    return position;
  }

  const values = new Map<string, number>();
  function value(name: string): number {
    const found = values.get(name);
    if (found !== undefined) return found;
    const position = values.size;
    values.set(name, position);
    return position;
  }

  const c = coverage === undefined ? undefined : bounds(catalog, coverage, value);
  const b: GrantLayer[] = [];
  const indices = new Map<Input, number>();
  for (const input of layers(evidence)) {
    const rules = packRules(catalog, input.rules, source, value);
    const links = input.links === undefined ? undefined : mapLinks(input.links, source, "links");
    const children = input.branches?.map((child) => {
      const index = indices.get(child);
      if (index === undefined) malformed("branches");
      return index;
    });
    indices.set(input, b.length);
    b.push({ r: rules, ...(links && { l: links }), ...(children?.length && { b: children }) });
  }
  return { v: 1, s, k: [...values.keys()], b, ...(c && { c }) };
}

function packRules(
  catalog: Catalog,
  rules: readonly Rule[],
  source: (id: Subject) => number,
  value: (name: string) => number,
): GrantLayer["r"] {
  const rows = new Map<PlaceKey, Item[]>();
  for (const rule of rules) {
    const key = rulePlace(rule);
    // A canonical place or pattern may be inert today and relevant under a later catalog.
    checkKey(key, undefined);
    knownValue(catalog, rule.value);
    checkFields(rule);
    const items = rows.get(key) ?? [];
    const item: Item = [value(rule.value), kinds.indexOf(rule.kind), source(rule.subject)];
    if (rule.notBefore !== undefined) item.push(rule.expiresAt ?? null, rule.notBefore);
    else if (rule.expiresAt !== undefined) item.push(rule.expiresAt);
    items.push(item);
    rows.set(key, items);
  }
  return Object.fromEntries(rows);
}

function mapLinks<T, U>(
  links: readonly (readonly [T, T])[],
  map: (id: T) => U,
  field: "grants" | "links",
): [U, U][] {
  if (!Array.isArray(links)) malformed(field);
  const result: [U, U][] = [];
  for (const pair of links) {
    if (!Array.isArray(pair) || pair.length !== 2) malformed(field);
    result.push([map(pair[0]), map(pair[1])]);
  }
  return result;
}

function layers(evidence: Evidence): Input[] {
  const graph = new Map<Input, readonly Branch[]>();
  const pending = new Set<Input>([evidence]);
  for (const layer of pending) {
    if (layer.grants !== undefined) malformed("grants");
    if (!Array.isArray(layer.rules)) malformed("rules");
    if (layer.branches !== undefined && !Array.isArray(layer.branches)) malformed("branches");
    const children: readonly Branch[] = layer.branches ?? [];
    for (const child of children) {
      if (!isRecord(child)) malformed("branches");
      if (child.subject !== undefined) malformed("subject");
      if (child.at !== undefined) malformed("at");
      pending.add(child);
    }
    graph.set(layer, children);
  }
  const result = orderDependencies(graph);
  if ("cycle" in result) malformed("branches");
  return result.order;
}

function bounds(
  catalog: Catalog,
  coverage: GrantCoverage,
  value: (name: string) => number,
): Grants["c"] {
  const { patterns } = indexOfCatalog(catalog);
  function names(input: unknown): number[] {
    const list = typeof input === "string" ? [input] : input;
    if (!Array.isArray(list)) malformed("coverage");
    const ids = new Set<number>();
    for (const name of list) {
      checkPermission(patterns, name);
      ids.add(value(name));
    }
    return [...ids];
  }
  if (typeof coverage === "string") return [[names(coverage)]];
  if (!Array.isArray(coverage)) malformed("coverage");
  if (coverage.length === 0) return [];
  if (typeof coverage[0] === "string") return [[names(coverage)]];
  const pairs: [number[], PlaceKey, 1?][] = [];
  for (const pair of coverage) {
    if (!isRecord(pair) || (pair.target === undefined) === (pair.subtree === undefined))
      malformed("coverage");
    const key = pair.target === undefined ? pair.subtree : pair.target;
    if (typeof key !== "string") malformed("coverage");
    checkKey(key, catalog.places);
    const ids = names(pair.permissions);
    pairs.push(pair.target === undefined ? [ids, key, 1] : [ids, key]);
  }
  return pairs;
}

/**
 * Validate the entire transport shape, not its authenticity, applicability or freshness.
 * @throws `ERR_AUTHZ_MALFORMED` for malformed grants or an unsupported version.
 */
export function validateGrants(grants: unknown): asserts grants is Grants {
  checkHeader(grants);
  coverageFor(grants);
  // Slot zero is supplied by the carrier, not read from the tables.
  unpack(grants, 0, undefined);
}

function checkHeader(grants: unknown): asserts grants is Grants {
  if (
    !isRecord(grants) ||
    grants.v !== 1 ||
    !Array.isArray(grants.k) ||
    !Array.isArray(grants.s) ||
    !Array.isArray(grants.b) ||
    !grants.b.length
  )
    malformed("grants");
  for (const date of [grants.iat, grants.nbf, grants.exp]) {
    if (date !== undefined && !Number.isFinite(date)) malformed("grants");
  }
  for (const name of grants.k) {
    if (typeof name !== "string" || !(isPattern(name) || isRoleName(name))) malformed("grants");
  }
  for (const id of grants.s) subjectKey(id);
}

function entry<T>(table: readonly T[], index: number): T {
  if (!Number.isSafeInteger(index) || index < 0 || index >= table.length) malformed("grants");
  const item = table[index];
  if (item === undefined) malformed("grants");
  return item;
}

/** Inspect coverage independently of live answers. Omitted coverage permits every question. */
export function coverageFor(grants: Grants, chain?: Set<string>): Set<Permission> | undefined {
  if (grants.c === undefined) return undefined;
  if (!Array.isArray(grants.c)) malformed("grants");
  const covered = new Set<Permission>();
  const target = chain?.values().next().value;
  for (const pair of grants.c) {
    if (!Array.isArray(pair) || pair.length < 1 || pair.length > 3 || !Array.isArray(pair[0]))
      malformed("grants");
    const [ids, key, descendants] = pair;
    if (pair.length > 1) checkKey(key, undefined);
    if (pair.length === 3 && descendants !== 1) malformed("grants");
    const applies = key === undefined || key === target || (descendants === 1 && chain?.has(key));
    for (const id of ids) {
      const name = entry(grants.k, id);
      if (!isPermission(name)) malformed("grants");
      if (applies) covered.add(name);
    }
  }
  return covered;
}

/** Possible answer changes in an already validated snapshot, including nested rules. */
export function grantSchedule(grants: Grants): number[] {
  const times = new Set<number>();
  if (grants.nbf !== undefined) times.add(grants.nbf);
  if (grants.exp !== undefined) times.add(grants.exp);

  for (const layer of grants.b) {
    for (const rows of Object.values(layer.r)) {
      for (const [, , , end, start] of rows) {
        if (start !== undefined) times.add(start);
        if (end !== null && end !== undefined) times.add(end);
      }
    }
  }

  return [...times].toSorted((a, b) => a - b);
}

/** Check the wrapper even when another branch already used the same snapshot. */
export function grantOf(source: {
  grants: Grants;
  rules?: unknown;
  links?: unknown;
  branches?: unknown;
}): Grants {
  if (source.rules !== undefined || source.links !== undefined || source.branches !== undefined)
    malformed("grants");
  return source.grants;
}

/** All branches in a call share the subject binding, target chain and instant. */
export function grantReader(
  subject: Subject,
  at: Time,
): (grants: Grants, target: Permission, chain: Set<string>) => Evidence | undefined {
  let snapshots: Map<Grants, ReturnType<typeof openGrants>> | undefined;
  return (grants, target, chain) => {
    snapshots ??= new Map();
    let opened = snapshots.get(grants);
    if (!opened) {
      opened = openGrants(grants, subject, chain, at);
      snapshots.set(grants, opened);
    }
    if (opened.covered && !opened.covered.has(target)) return undefined;
    return opened.evidence;
  };
}

function openGrants(
  grants: Grants,
  subject: Subject,
  chain: Set<string>,
  at: Time,
): { covered?: Set<Permission>; evidence: Evidence } {
  checkHeader(grants);
  if (grants.nbf !== undefined && at < grants.nbf)
    refuse(
      "ERR_AUTHZ_GRANTS_INACTIVE",
      { claim: "nbf", time: grants.nbf },
      "Grants are not valid yet.",
    );
  if (grants.exp !== undefined && at >= grants.exp)
    refuse("ERR_AUTHZ_GRANTS_INACTIVE", { claim: "exp", time: grants.exp }, "Grants have expired.");
  const covered = coverageFor(grants, chain);
  let evidence: Evidence | undefined;
  return {
    covered,
    get evidence() {
      return (evidence ??= unpack(grants, subject, chain));
    },
  };
}

function unpack(grants: Grants, subject: Subject, chain: Set<string> | undefined): Evidence {
  function source(index: number): Subject {
    if (index === 0) return subject;
    if (!Number.isSafeInteger(index)) malformed("grants");
    return entry(grants.s, index - 1);
  }
  const branches: Branch[] = [];
  const referenced = new Set<number>();
  for (const layer of grants.b) {
    if (!isRecord(layer) || !isRecord(layer.r)) malformed("grants");
    const branch: Branch = { rules: unpackRules(layer.r, chain, source, grants.k) };
    if (layer.l !== undefined) branch.links = mapLinks(layer.l, source, "grants");
    if (layer.b !== undefined) {
      if (!Array.isArray(layer.b)) malformed("grants");
      const children: Branch[] = [];
      for (const index of layer.b) {
        children.push(entry(branches, index));
        referenced.add(index);
      }
      branch.branches = children;
    }
    branches.push(branch);
  }
  // Every edge points backwards. Only the last layer may have no parent.
  if (referenced.size !== branches.length - 1) malformed("grants");
  return { ...entry(branches, branches.length - 1), subject };
}

function unpackRules(
  rows: GrantLayer["r"],
  chain: Set<string> | undefined,
  source: (id: number) => Subject,
  values: readonly string[],
): Rule[] {
  const rules: Rule[] = [];
  for (const key of chain ?? Object.keys(rows)) {
    if (!Object.hasOwn(rows, key)) continue;
    checkKey(key, undefined);
    const items = rows[key];
    if (!Array.isArray(items)) malformed("grants");
    for (const row of items) {
      if (!Array.isArray(row) || row.length < 3 || row.length > 5) malformed("grants");
      const [id, kind, owner, end, start] = row;
      const rule: Rule = {
        subject: source(owner),
        kind: entry(kinds, kind),
        value: entry(values, id),
        place: key,
      };
      if (row.length >= 4 && !(row.length === 5 && end === null)) {
        if (!Number.isFinite(end)) malformed("grants");
        rule.expiresAt = end;
      }
      if (row.length === 5) {
        if (!Number.isFinite(start)) malformed("grants");
        rule.notBefore = start;
      }
      rules.push(rule);
    }
  }
  return rules;
}
