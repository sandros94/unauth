import type { Store } from "./schema.ts";
import { type Query, SUBJECTS } from "./statements.ts";

/** No answer means the index is missing or stale. Ask the reader with fresh evidence instead. */
export function askInSql(db: Store, query: Query): boolean | undefined {
  const { catalog, question, target, subject, at } = query;
  const row = db.prepare(DECISION).get({
    subject,
    at,
    permission: question.input,
    chain: JSON.stringify(target.chain),
    catalog: JSON.stringify(catalog),
  });

  return row && row.allowed === 1;
}

// The target is at distance zero. An exclusion cannot reach a nearer assignment.
// A restriction matches a step only if its value contributes that step directly.
const DECISION = `
  WITH chain(place, distance) AS (SELECT value, key FROM json_each($chain)),
  active AS (
    SELECT kind, subject, value, distance
    -- Probe the rules index with each chain key before joining the catalog paths.
    FROM chain CROSS JOIN rules USING (place)
    WHERE subject IN (${SUBJECTS})
      AND value IN (
        SELECT direct.value FROM paths p JOIN json_each(p.steps) step
        JOIN paths direct ON direct.destination = step.value AND direct.steps = json_array(step.value)
        WHERE p.destination = $permission
      )
      AND (notBefore IS NULL OR notBefore <= $at)
      AND (expiresAt IS NULL OR expiresAt > $at)
  )
  SELECT EXISTS (
    SELECT 1 FROM active a JOIN paths p ON p.value = a.value
    WHERE a.kind = 'assign' AND p.destination = $permission
      AND NOT EXISTS (
        SELECT 1 FROM json_each(p.steps) step
        JOIN paths direct ON direct.destination = step.value AND direct.steps = json_array(step.value)
        JOIN active r ON r.value = direct.value
        WHERE r.kind = 'deny'
           OR (r.kind = 'exclude' AND r.subject IN ($subject, a.subject) AND r.distance <= a.distance)
      )
  ) AS allowed
  FROM indexed_catalog WHERE declarations = $catalog`;
