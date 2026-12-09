import type { Catalog, CatalogData } from "../../../../src/z/catalog.ts";
import type { CouldOptions, IssueGrantsOptions } from "../../../../src/z/grants.ts";
import type { AskOptions } from "../../../../src/z/ask.ts";
import type { ValidateRoleOptions, ValidateStatementOptions } from "../../../../src/z/validate.ts";
import type { Decision, Diverged, Question, SubjectStatements } from "../../../../src/z/types.ts";

/** One problem validation found in a value, at the member `path` names. */
export interface Issue {
  code: string;
  /** `["kind"]`, `["entries", 2]`, or `[]` when the value is not an object. */
  path: readonly (string | number)[];
  message: string;
  cause?: unknown;
}

/**
 * The functions of an engine the cases call: those of `unauth/z`, or others of the same shape.
 * Each one either answers or throws an `UnauthError` whose `code` names the refusal.
 */
export interface Engine {
  defineCatalog(data: CatalogData): Catalog;
  /** Answers a question from the statements handed over, every one taken as applying. */
  ask(
    catalog: Catalog,
    read: SubjectStatements,
    question: Question,
    options?: AskOptions,
  ): Decision;
  /** Answers a question from grants, one set or several read together. */
  could(catalog: Catalog, grants: unknown, question: Question, options?: CouldOptions): Decision;
  /**
   * What of grants, one set or several, has diverged from the catalog, without a question:
   * `undefined` when both segments of every set match. Refuses what every read refuses, and, of a
   * set whose segment differs, a permission table, a preset table or a stored role table that is
   * malformed, since it reads those whole.
   */
  diverged(catalog: Catalog, grants: unknown, options?: CouldOptions): Diverged | undefined;
  /**
   * Validates one whole grants object against every rule of its form, where the application
   * receives one: throws `ERR_AUTHZ_MALFORMED` for a rule that fails, `ERR_AUTHZ_GRANTS_FORMAT`
   * for another revision, and `ERR_AUTHZ_GRANTS_TIME` with the reason in its `cause`: `future`
   * when the clock reads earlier than the issue by more than the clock tolerance, when one is
   * given, `old` when the issue plus the maximum age and the clock tolerance is not later than the
   * clock.
   */
  assertGrants(catalog: Catalog, value: unknown, options?: CouldOptions): void;
  issueGrants(catalog: Catalog, read: SubjectStatements, options?: IssueGrantsOptions): unknown;
  /** Every problem of the statement, none when it may be written. */
  validateStatement(
    catalog: Catalog,
    value: unknown,
    options?: ValidateStatementOptions,
  ): readonly Issue[];
  /** Every problem of the stored role, none when it may be written. */
  validateRole(catalog: Catalog, value: unknown, options?: ValidateRoleOptions): readonly Issue[];
  placeChain(key: string): string[];
  placeRange(key: string): { after: string; before: string };
}
