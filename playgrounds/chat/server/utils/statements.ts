import type { RequestEvent } from "nuxt/server";
import { type Statement, type StoredRole, parsePlace, placeKey } from "unauth/z";
import type { StatementsRead, StatementsScope } from "#unauth/server";

export async function basesOf(event: RequestEvent, userId: string): Promise<string[]> {
  const member = await readMember(event, userId);
  return (member?.servers ?? []).map((server) => placeKey({ server }));
}

export async function statementsOf(
  event: RequestEvent,
  subject: string,
  scope: StatementsScope,
): Promise<StatementsRead> {
  const member = await readMember(event, subject);
  if (member === null) return { statements: [] };
  const asked = serversIn(scope);
  const docs = await readServers(
    event,
    member.servers.filter((server) => asked.has(server)),
  );
  const statements: Statement[] = [];
  const roles: StoredRole[] = [];
  for (const doc of docs) {
    const membership = doc.members[subject];
    if (membership === undefined) continue;
    const identifiers = new Set([
      subject,
      groupId(doc.id, "everyone"),
      ...membership.roles.map((role) => groupId(doc.id, role)),
    ]);
    for (const statement of doc.statements) {
      if (!identifiers.has(statement.subject)) continue;
      if (statement.expiresAt !== undefined && statement.expiresAt <= scope.at) continue;
      statements.push(statement);
    }
    roles.push(...doc.storedRoles);
  }
  return { statements, roles };
}

function serversIn(scope: StatementsScope): Set<string> {
  const servers = new Set<string>();
  for (const key of scope.chain) {
    if (key === "/") continue;
    const [level, value] = parsePlace(key)[0] ?? [];
    if (level === "server" && value !== undefined) servers.add(value);
  }
  return servers;
}
