import { defineEventHandler, getRouterParam } from "nuxt/server";
import { validateStatement } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  const caller = await requireUser(event);
  const body = await readFields(event, ["kind", "subject", "value"]);
  const { endsIn } = body;
  if (
    endsIn !== undefined &&
    (typeof endsIn !== "number" || !Number.isSafeInteger(endsIn) || endsIn <= 0)
  ) {
    throw unprocessable("A statement ends in a whole number of seconds, 1 or more.");
  }
  const resource = await requireResource(getRouterParam(event, "id") ?? "");

  await authorize(event, { permission: "access:manage", place: resource.place }, { fresh: true });
  await assertSubject(caller.id, body.subject);

  const roles = body.kind === "assign" ? await readStoredRoles(body.value) : [];
  const { issues, value: statement } = validateStatement(
    catalog,
    {
      kind: body.kind,
      subject: body.subject,
      value: body.value,
      place: resource.place,
      ...(endsIn === undefined ? {} : { expiresAt: Math.floor(Date.now() / 1000) + endsIn }),
    },
    { roles },
  );
  if (statement === undefined) throw unprocessable("Check the statement.", { issues });

  const { kind, subject, value, place = "/", expiresAt = null } = statement;
  const db = await useDB();
  await db.sql`INSERT INTO statements (kind, subject, value, place, expires_at) VALUES (${kind}, ${subject}, ${value}, ${place}, ${expiresAt}) ON CONFLICT (kind, subject, value, place) DO UPDATE SET expires_at = excluded.expires_at`;

  return statement;
});
