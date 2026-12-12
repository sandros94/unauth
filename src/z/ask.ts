import { compiledOf } from "./_internal/compiled.ts";
import { decidePermission } from "./_internal/decide.ts";
import { readAsked } from "./_internal/question.ts";
import { askedRoleReader } from "./_internal/roles.ts";
import { readAskedStatements, readSubjectStatements } from "./_internal/statements.ts";
import { clockSeconds } from "./_internal/time.ts";
import type { Catalog } from "./catalog.ts";
import type { Decision, Question, Statement, SubjectStatements } from "./types.ts";

export interface AskOptions {
  now?: () => number;
}

export function ask<TPermission extends string, TStatement extends Statement>(
  catalog: Catalog<TPermission>,
  read: SubjectStatements<TStatement>,
  question: Question<NoInfer<TPermission>>,
  options?: AskOptions,
): Decision<TStatement> {
  const compiled = compiledOf(catalog);
  const asked = readAsked(compiled, question);
  const { subject, statements, roles } = readSubjectStatements(read);
  const time = clockSeconds(options);
  const source = {
    catalog: compiled,
    roles: askedRoleReader(compiled, roles),
    statements: readAskedStatements(compiled, statements, asked),
  };
  const { allowed, by } = decidePermission(source, { ...asked, subject, time });
  if (!by) return { allowed, covered: true };
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the source is the very object handed in
  return { allowed, covered: true, by: by.source as TStatement };
}

export function assertQuestion<TPermission extends string>(
  catalog: Catalog<TPermission>,
  value: unknown,
): asserts value is Question<TPermission> {
  readAsked(compiledOf(catalog), value);
}
