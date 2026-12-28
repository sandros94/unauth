import { type Catalog, type Permission, read } from "unauth/z";

import { prepareQuestion, readForQuestion } from "../storage/statements.ts";
import type { Database } from "./db.ts";

export function canNow(
  db: Database,
  catalog: Catalog,
  {
    subject,
    permission,
    place = "/",
    at = Date.now() / 1000,
  }: {
    subject: string;
    permission: Permission;
    place?: string;
    at?: number;
  },
): boolean {
  const query = prepareQuestion(catalog, { subject, permission, place, at });
  const evidence = readForQuestion(db, query);
  return read(catalog).with(evidence).can(query.question, query.target);
}
