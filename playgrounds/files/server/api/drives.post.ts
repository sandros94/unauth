import { defineEventHandler } from "nuxt/server";
import { placeKey, validateStatement } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  const { user, org } = await requireOrg(event);
  const body = await readFields(event, ["name"]);
  const name = body.name.trim();
  if (name === "" || name.length > 80) throw unprocessable("A name holds 1 to 80 characters.");

  await authorize(event, { permission: "drive:create", place: org.admin }, { fresh: true });

  const id = newId();
  const place = placeKey({ drive: id }, { under: orgPlace(org.id) });
  const statement = { kind: "assign" as const, subject: user.id, value: "manager", place };
  const { issues } = validateStatement(catalog, statement);
  if (issues.length > 0) throw unprocessable("Invalid drive.", { issues });

  await inTransaction(async (tx) => {
    await tx.query(
      "INSERT INTO items (id, kind, name, org_id, place) VALUES ($1, 'drive', $2, $3, $4)",
      [id, name, org.id, place],
    );
    await placeStatement(statement, { tx });
  });

  return { id, kind: "drive" as const, name, place };
});
