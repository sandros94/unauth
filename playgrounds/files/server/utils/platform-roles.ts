import { type RequestEvent, getRouterParam } from "nuxt/server";
import type { StatementIdentity } from "unauth/z";

export async function requirePlatformRole(
  event: RequestEvent,
  role: string,
): Promise<StatementIdentity & { kind: "assign"; value: PlatformRole; place: string }> {
  const { user, org } = await requireOrg(event);
  const name = getRouterParam(event, "name") ?? "";
  const platformRole = platformRoles.find((known) => known === role);
  if (platformRole === undefined) {
    throw unprocessable(`A platform role is one of ${platformRoles.join(", ")}.`);
  }

  await authorize(event, { permission: "member:manage", place: org.admin }, { fresh: true });

  const person = await requirePersonInOrg(name, org.id);
  if (person.id === user.id) throw forbidden("You can't change your own platform roles.");

  return { kind: "assign", subject: person.id, value: platformRole, place: org.admin };
}
