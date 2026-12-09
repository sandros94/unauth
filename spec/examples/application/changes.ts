import type { DatabaseSync } from "node:sqlite";
import type { Catalog, Statement, ValidationIssue } from "unauth/z";
import { validateStatement } from "unauth/z";
import { presetsOf, readRoles } from "../storage/roles.ts";

export function statementIssues(
  db: DatabaseSync,
  catalog: Catalog,
  statements: readonly Statement[],
): ValidationIssue[] {
  const presets = presetsOf(catalog);
  const named = statements
    .filter(({ kind, value }) => kind === "assign" && !presets.includes(value))
    .map(({ value }) => value);
  const roles = named.length === 0 ? [] : readRoles(db, named);
  return statements.flatMap((statement) => validateStatement(catalog, statement, { roles }).issues);
}
