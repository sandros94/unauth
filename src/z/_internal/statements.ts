import { isRecord } from "../../_internal/shared.ts";
import type { UnauthError } from "../../error.ts";
import type { Statement, StatementKind } from "../types.ts";
import type { CompiledCatalog } from "./compiled.ts";
import { malformed } from "./errors.ts";
import { isPattern, isRoleName } from "./grammar.ts";
import { assertKey, chainOf, keyMalformed } from "./keys.ts";
import { blocking, down, isSpellingOf, wanted } from "./permissions.ts";
import { assertTime } from "./time.ts";

export interface ReadStatement {
  readonly kind: StatementKind;
  readonly subject: string;
  readonly value: string;
  readonly place: string;
  readonly expiresAt: number | undefined;
  readonly source: Statement;
}

export function readSubjectStatements(read: unknown): {
  subject: string;
  statements: unknown;
  roles: unknown;
} {
  if (!isRecord(read)) throw statementMalformed(read);
  const { subject, statements, roles } = read;
  if (!isFilled(subject)) {
    throw malformed("The subject is not an identifier.", { what: "subject", value: subject });
  }
  return { subject, statements, roles };
}

export function readAskedStatements(
  catalog: CompiledCatalog,
  statements: unknown,
  asked: { readonly permission: string; readonly place: string },
): ReadStatement[] {
  if (!Array.isArray(statements)) throw statementMalformed(statements);
  const list: readonly unknown[] = statements;
  const chain = new Set(chainOf(asked.place));
  const { permission } = asked;
  const looked: Record<StatementKind, ReadonlySet<string> | undefined> = {
    allow: wanted(catalog, permission),
    assign: undefined,
    deny: blocking(catalog, permission),
    exclude: down(catalog, permission),
  };
  const out: ReadStatement[] = [];
  for (const statement of list) {
    if (!isRecord(statement)) throw statementMalformed(statement);
    const { kind, value, place = "/" } = statement;
    if (typeof place !== "string") throw keyMalformed(place);
    if (!chain.has(place)) continue;
    if (!isKind(kind)) continue;
    const permissions = looked[kind];
    if (permissions && !isSpellingOf(value, permissions)) continue;
    out.push(readWellFormed(statement, chain));
  }
  return out;
}

export function readWrittenStatements(statements: unknown): ReadStatement[] {
  if (!Array.isArray(statements)) throw statementMalformed(statements);
  const canonical = new Set<string>();
  return statements.map((statement: unknown) => readWellFormed(statement, canonical));
}

export function isKind(value: unknown): value is StatementKind {
  return typeof value === "string" && KINDS.has(value);
}

export function isFilled(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

export function statementMalformed(value: unknown): UnauthError<"ERR_AUTHZ_MALFORMED"> {
  return malformed("The statement is not in its shape.", { what: "statement", value });
}

const KINDS: ReadonlySet<string> = new Set<StatementKind>(["allow", "assign", "deny", "exclude"]);

function readWellFormed(statement: unknown, canonical = new Set<string>()): ReadStatement {
  if (!isRecord(statement)) throw statementMalformed(statement);
  const { kind, subject, value, place, expiresAt } = statement;
  if (!isKind(kind) || !isFilled(subject) || !isFilled(value)) throw statementMalformed(statement);
  if (kind === "assign" ? !isRoleName(value) : !isPattern(value))
    throw statementMalformed(statement);
  return {
    kind,
    subject,
    value,
    place: place === undefined ? "/" : checkedKey(place, canonical),
    expiresAt: expiresAt === undefined ? undefined : assertTime(expiresAt),
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- every member the type names was checked above
    source: statement as unknown as Statement,
  };
}

function checkedKey(place: unknown, canonical: Set<string>): string {
  if (typeof place === "string" && canonical.has(place)) return place;
  const key = assertKey(place);
  canonical.add(key);
  return key;
}
