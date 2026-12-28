import {
  type Catalog,
  type Evidence,
  type Permission,
  type Rule,
  place,
  related,
  validateRule,
} from "unauth/z";

import type { Store } from "./schema.ts";

export type Query = ReturnType<typeof prepareQuestion>;

export const SUBJECTS = `SELECT $subject UNION SELECT team FROM memberships WHERE member = $subject`;

export function prepareQuestion(
  catalog: Catalog,
  {
    subject,
    permission,
    place: key,
    at,
  }: { subject: string; permission: Permission; place: string; at: number },
) {
  if (!subject || !Number.isFinite(at))
    throw new TypeError("Supply a subject and a finite time in seconds.");

  return {
    catalog,
    subject,
    at,
    question: related(catalog, permission),
    target: place(catalog, key),
  };
}

export function readForQuestion(db: Store, query: Query): Evidence {
  const { catalog, subject, question, target, at } = query;
  return { subject, at, rules: selectRules(db, catalog, subject, question, target, at) };
}

/** Issue for this target only. Include scheduled rules even when they are not live yet. */
export function rulesForIssue(
  db: Store,
  catalog: Catalog,
  {
    subject,
    permissions,
    place: key = "/",
  }: {
    subject: string;
    permissions: readonly Permission[];
    place?: string;
  },
): Rule[] {
  return selectRules(
    db,
    catalog,
    subject,
    related(catalog, permissions),
    place(catalog, key),
    null,
  );
}

function selectRules(
  db: Store,
  catalog: Catalog,
  subject: string,
  question: ReturnType<typeof related>,
  target: Query["target"],
  at: number | null,
): Rule[] {
  const rows = db.prepare(SELECT_RULES).all({
    subject,
    at,
    chain: JSON.stringify(target.chain),
    values: JSON.stringify(question.values),
  });

  return rows.map(({ kind, subject: source, value, place: key, notBefore, expiresAt }): Rule => {
    if (
      (kind !== "assign" && kind !== "deny" && kind !== "exclude") ||
      typeof source !== "string" ||
      typeof value !== "string" ||
      typeof key !== "string" ||
      (notBefore !== null && typeof notBefore !== "number") ||
      (expiresAt !== null && typeof expiresAt !== "number")
    )
      throw new TypeError("Unexpected SQLite rule row.");

    return {
      kind,
      subject: source,
      value,
      place: place(catalog, key).key,
      ...(notBefore === null ? {} : { notBefore }),
      ...(expiresAt === null ? {} : { expiresAt }),
    };
  });
}

export function insertRule(db: Store, catalog: Catalog, rule: Rule, options: { at: number }): void {
  validateRule(catalog, rule, options);
  const { kind, subject, value, place: key = "/", notBefore, expiresAt } = rule;
  db.prepare(INSERT_RULE).run(
    kind,
    String(subject),
    value,
    key,
    notBefore ?? null,
    expiresAt ?? null,
  );
}

const INSERT_RULE = `INSERT INTO rules (kind, subject, value, place, notBefore, expiresAt)
                     VALUES (?, ?, ?, ?, ?, ?)`;

const SELECT_RULES = `
  SELECT kind, subject, value, place, notBefore, expiresAt
  FROM rules
  WHERE subject IN (${SUBJECTS})
    AND place IN (SELECT value FROM json_each($chain))
    AND value IN (SELECT value FROM json_each($values))
    AND ($at IS NULL OR (
      (notBefore IS NULL OR notBefore <= $at) AND (expiresAt IS NULL OR expiresAt > $at)
    ))`;
