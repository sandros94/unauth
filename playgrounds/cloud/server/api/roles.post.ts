import { defineHandler } from "nuxt/server";
import { isUnauthError } from "unauth/error";
import { db } from "../db";
import { createCatalog, PRESETS, withPolicy } from "../utils/access";
import { invalidInput, readForm, requireText } from "../utils/http";

export default defineHandler(async (event) => {
  const fields = await readForm(event);
  const name = requireText(fields.name);
  if (!Array.isArray(fields.entries) || fields.entries.length > 24)
    throw invalidInput("Supply up to 24 role entries.");
  const entries = fields.entries.map((entry) => requireText(entry, 65));

  return withPolicy(event, ({ assertAccess, roles }) => {
    assertAccess("role:manage", "/");
    if (Object.hasOwn(PRESETS, name)) throw invalidInput("Choose a name other than a preset.");
    if (!Object.hasOwn(roles, name) && Object.keys(roles).length >= 16)
      throw invalidInput("Edit one of the 16 existing roles.");
    try {
      createCatalog({ ...roles, [name]: entries });
    } catch (error) {
      if (!isUnauthError(error, "ERR_AUTHZ_CATALOG_INVALID")) throw error;
      throw invalidInput(
        "Check the role name, permissions and references. Roles cannot form a cycle.",
      );
    }

    db.prepare(
      `INSERT INTO roles VALUES (?,?) ON CONFLICT(name) DO UPDATE SET entries=excluded.entries`,
    ).run(name, JSON.stringify(entries));
    return { name };
  });
});
