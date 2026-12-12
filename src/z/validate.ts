import { compiledOf } from "./_internal/compiled.ts";
import { errorOf } from "./_internal/issues/issue.ts";
import { roleIssues } from "./_internal/issues/role.ts";
import { indexRoles, roleReader } from "./_internal/roles.ts";
import { statementIssues } from "./_internal/issues/statement.ts";
import { clockSeconds } from "./_internal/time.ts";
import type { Catalog } from "./catalog.ts";
import type { Statement, StoredRole, Validation, ValidationIssue } from "./types.ts";

export interface ValidateStatementOptions {
  roles?: readonly StoredRole[];
  now?: () => number;
}

export interface ValidateRoleOptions {
  roles?: readonly StoredRole[];
}

export function validateStatement(
  catalog: Catalog,
  value: unknown,
  options?: ValidateStatementOptions,
): Validation<Statement> {
  const compiled = compiledOf(catalog);
  const time = clockSeconds(options);
  const roles = roleReader(compiled, options?.roles);
  return validated<Statement>(value, statementIssues(compiled, roles, value, time));
}

export function assertStatement(
  catalog: Catalog,
  value: unknown,
  options?: ValidateStatementOptions,
): asserts value is Statement {
  const [issue] = validateStatement(catalog, value, options).issues;
  if (issue) throw errorOf(issue);
}

export function validateRole(
  catalog: Catalog,
  value: unknown,
  options?: ValidateRoleOptions,
): Validation<StoredRole> {
  const compiled = compiledOf(catalog);
  return validated<StoredRole>(value, roleIssues(compiled, value, indexRoles(options?.roles)));
}

export function assertRole(
  catalog: Catalog,
  value: unknown,
  options?: ValidateRoleOptions,
): asserts value is StoredRole {
  const [issue] = validateRole(catalog, value, options).issues;
  if (issue) throw errorOf(issue);
}

function validated<TValue>(value: unknown, issues: ValidationIssue[]): Validation<TValue> {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- with no issue, the value is in the form every check read
  return issues.length === 0 ? { issues, value: value as TValue } : { issues };
}
