import { compiledOf } from "./_internal/compiled.ts";
import type { CompiledCatalog } from "./_internal/compiled.ts";
import { malformed, optionInvalid } from "./_internal/errors.ts";
import { divergedOf } from "./_internal/grants/diverged.ts";
import { type GrantsHead, assertIssued, basesOf, readHead } from "./_internal/grants/form.ts";
import { issueSet } from "./_internal/grants/issue.ts";
import { readSet } from "./_internal/grants/read.ts";
import { assertGrantsSet } from "./_internal/grants/validate.ts";
import { assertKey, covers } from "./_internal/keys.ts";
import { readAsked } from "./_internal/question.ts";
import { indexRoles } from "./_internal/roles.ts";
import { readSubjectStatements, readWrittenStatements } from "./_internal/statements.ts";
import { assertFits } from "./_internal/structure.ts";
import { type ReadTimes, clockSeconds, readTimes } from "./_internal/time.ts";
import type { Catalog } from "./catalog.ts";
import type {
  Decision,
  Diverged,
  Grants,
  GrantsPart,
  Question,
  Statement,
  SubjectStatements,
} from "./types.ts";

export interface IssueGrantsOptions {
  bases?: readonly string[];
  omit?: readonly GrantsPart[];
  now?: () => number;
}

export function issueGrants(
  catalog: Catalog,
  read: SubjectStatements,
  options?: IssueGrantsOptions,
): Grants {
  const compiled = compiledOf(catalog);
  const { subject, statements, roles } = readSubjectStatements(read);
  const bases = readBases(compiled, options?.bases);
  const copies = !readOmit(options?.omit).has("presets");
  const time = clockSeconds(options);
  const stored = indexRoles(roles);
  const written = readWrittenStatements(statements);
  return issueSet(compiled, stored, written, { subject, bases, time, copies });
}

export interface CouldOptions {
  now?: () => number;
  clockTolerance?: number;
  maxAge?: number;
}

export function could<TPermission extends string>(
  catalog: Catalog<TPermission>,
  grants: unknown,
  question: Question<NoInfer<TPermission>>,
  options?: CouldOptions,
): Decision<Omit<Statement, "subject">> {
  const compiled = compiledOf(catalog);
  const times = readTimes(options);
  const asked = readAsked(compiled, question);
  const sets = readHeads(grants, times);
  const covering = sets.filter(({ grants: set }) =>
    basesOf(set).some((base) => covers(base, asked.place)),
  );
  let decisive: Omit<Decision<Omit<Statement, "subject">>, "covered"> | undefined;
  for (const set of covering) {
    const answer = readSet(compiled, set, { ...asked, time: times.earliest });
    if (!decisive || (decisive.allowed && !answer.allowed)) decisive = answer;
  }
  const decision = decisive ? { ...decisive, covered: true } : { allowed: false, covered: false };
  const told = divergedOf(compiled, sets);
  return told ? { ...decision, diverged: told } : decision;
}

export interface DivergedOptions {
  now?: () => number;
  clockTolerance?: number;
  maxAge?: number;
}

export function diverged(
  catalog: Catalog,
  grants: unknown,
  options?: DivergedOptions,
): Diverged | undefined {
  const compiled = compiledOf(catalog);
  return divergedOf(compiled, readHeads(grants, readTimes(options)));
}

export interface AssertGrantsOptions {
  now?: () => number;
  clockTolerance?: number;
  maxAge?: number;
}

export function assertGrants(
  catalog: Catalog,
  value: unknown,
  options?: AssertGrantsOptions,
): asserts value is Grants {
  compiledOf(catalog);
  const times = readTimes(options);
  if (Array.isArray(value)) {
    throw malformed("The grants are not one set.", { what: "grants", value });
  }
  assertGrantsSet(value, times);
}

function readHeads(grants: unknown, times: ReadTimes): GrantsHead[] {
  const list: readonly unknown[] = Array.isArray(grants) ? grants : [grants];
  return list.map((set) => {
    const head = readHead(set);
    assertIssued(head, times);
    return head;
  });
}

function readBases(catalog: CompiledCatalog, bases: unknown): string[] {
  if (bases === undefined) return ["/"];
  if (!Array.isArray(bases) || bases.length === 0) {
    throw malformed("The bases are not a list of places.", { what: "place", value: bases });
  }
  return bases.map((base: unknown) => assertFits(catalog, assertKey(base)));
}

function readOmit(omit: unknown): Set<GrantsPart> {
  if (omit === undefined) return new Set();
  if (!Array.isArray(omit) || !omit.every(isPart)) {
    throw optionInvalid("omit", "a list of parts of grants", omit);
  }
  return new Set(omit);
}

function isPart(value: unknown): value is GrantsPart {
  return value === "presets";
}
