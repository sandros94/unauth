import { defineEventHandler } from "nuxt/server";
import { validateStatement } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  const { item, subject, role, body } = await requireShareTarget(event);
  const { endsIn } = body;
  if (
    endsIn !== undefined &&
    (typeof endsIn !== "number" || !Number.isSafeInteger(endsIn) || endsIn <= 0)
  ) {
    throw unprocessable("A share ends in a whole number of seconds, 1 or more.");
  }

  const { issues, value: statement } = validateStatement(catalog, {
    kind: "assign",
    subject,
    value: role,
    place: item.place,
    ...(endsIn === undefined ? {} : { expiresAt: seconds() + endsIn }),
  });
  if (statement === undefined) throw unprocessable("Check the share.", { issues });
  await placeStatement(statement);

  return statement;
});
