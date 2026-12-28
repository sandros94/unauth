import { createError } from "nuxt/server";
import { defineCatalog } from "unauth/z";
import { catalog } from "../../shared/catalog";
import { execute } from "./storage";
import { invalid } from "./policy";

export const declarations = defineCatalog(catalog);

export function field(value: unknown, max = 80) {
  if (typeof value !== "string" || !value.trim() || value.length > max || value.includes("\0"))
    invalid();
  return value.trim();
}

// Every mutation in this single organisation competes for the same revision.
// A changed revision or an expired supporting rule leaves the mutation without an input row.
export async function change(version: string, sql: string, params: string[], until?: number) {
  const rows = await execute(
    `WITH gate AS (
   UPDATE revision SET version=version+1
   WHERE version=$1::bigint AND ($2::double precision IS NULL OR extract(epoch FROM clock_timestamp())<$2::double precision) RETURNING version
 ) ${sql}`,
    [version, until === undefined ? null : String(until), ...params],
  );
  if (rows.length !== 1)
    throw createError({
      status: 409,
      message: "Access or data changed. Reopen this section and try again.",
    });
}
