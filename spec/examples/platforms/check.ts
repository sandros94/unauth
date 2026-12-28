import { read } from "unauth/z";
import { vi } from "vitest";

import { askInSql } from "../storage/ask.ts";
import { rebuildPaths } from "../storage/paths.ts";

// Only the walkthrough pays for a second decision. Keep disagreements even if H3 handles an error.
const comparisons = vi.hoisted(() => ({ checked: 0, differences: [] as string[] }));

vi.mock(import("../storage/statements.ts"), async (original) => {
  const storage = await original();
  return {
    ...storage,
    readForQuestion(db, query) {
      const evidence = storage.readForQuestion(db, query);
      const { catalog, question, target } = query;
      const allowed = read(catalog).with(evidence).can(question, target);
      let sql = askInSql(db, query);
      if (sql === undefined) {
        rebuildPaths(db, catalog);
        sql = askInSql(db, query);
      }

      comparisons.checked++;
      if (allowed !== sql) comparisons.differences.push(`${question.input} at ${target.key}`);
      return evidence;
    },
  };
});

export function sqlAgreed(): void {
  if (!comparisons.checked) throw new Error("This walkthrough never checked current evidence.");
  if (comparisons.differences.length) {
    throw new Error(`SQLite disagreed with the reader: ${comparisons.differences.join(", ")}`);
  }
}
