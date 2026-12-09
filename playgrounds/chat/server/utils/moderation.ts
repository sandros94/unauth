import { type RequestEvent, createError, getRouterParam, readBody } from "nuxt/server";
import { type Statement, validateStatement } from "unauth/z";
import { catalog } from "#unauth/catalog";
import type { Permission, User } from "#unauth/server";

export async function moderate(
  event: RequestEvent,
  permission: Permission,
  options?: { place?: (doc: ServerDoc) => string },
): Promise<{ user: User; doc: ServerDoc }> {
  const user = await requireUser(event);
  const doc = await requireServer(event, idParam(event, "server"));
  const place = options?.place ? options.place(doc) : doc.place;
  await authorize(event, { permission, place }, { fresh: true });
  return { user, doc };
}

export async function moderateMemberRole(event: RequestEvent) {
  const { user, doc } = await moderate(event, "role:manage");
  const membership = doc.members[memberParam(event, doc, user)];
  if (membership === undefined) throw notFound();

  const role = doc.roles.find(({ id }) => id === getRouterParam(event, "role"));
  if (role === undefined) throw notFound();
  if (role.id === "everyone") throw badRequest("Every member holds everyone.");

  return { doc, membership, role: role.id };
}

export async function moderateOverwrite(event: RequestEvent) {
  const body: OverwriteBody | undefined = await readBody(event);
  const { user, doc } = await moderate(event, "channel:manage", {
    place: (server) => overwritePlace(server, body),
  });

  const subject =
    typeof body?.role === "string" && doc.roles.some(({ id }) => id === body.role)
      ? groupId(doc.id, body.role)
      : typeof body?.member === "string" && body.member in doc.members
        ? body.member
        : undefined;
  if (subject === undefined) throw badRequest("Name a role or a member of this server.");
  const kind = OVERWRITE_KINDS.find((known) => known === body?.kind);
  if (kind === undefined) throw badRequest("An overwrite is an allow, a deny or an exclude.");
  const value = OVERWRITE_PERMISSIONS.find((known) => known === body?.permission);
  if (value === undefined)
    throw badRequest(`An overwrite names one of ${OVERWRITE_PERMISSIONS.join(", ")}.`);

  const statement: Statement = { kind, subject, value, place: overwritePlace(doc, body) };

  return { user, doc, statement };
}

export function memberParam(event: RequestEvent, doc: ServerDoc, user: User): string {
  const id = idParam(event, "member");
  if (!(id in doc.members)) throw notFound();
  if (id === user.id) throw badRequest("Ask another moderator to do this to you.");
  return id;
}

export function holds(doc: ServerDoc, user: User, subject: string): boolean {
  if (subject === user.id || subject === groupId(doc.id, "everyone")) return true;
  return doc.members[user.id]?.roles.some((role) => groupId(doc.id, role) === subject) ?? false;
}

export function placeStatement(doc: ServerDoc, statement: Statement): void {
  const { issues } = validateStatement(catalog, statement, { roles: doc.storedRoles });
  if (issues.length > 0) {
    throw createError({
      status: 422,
      statusText: "Unprocessable Content",
      message: "Invalid statement",
      data: { issues },
    });
  }
  removeStatement(doc, statement);
  doc.statements.push(statement);
}

export function removeStatement(doc: ServerDoc, statement: Statement): void {
  doc.statements = doc.statements.filter(
    (held) =>
      held.kind !== statement.kind ||
      held.subject !== statement.subject ||
      held.value !== statement.value ||
      (held.place ?? "/") !== (statement.place ?? "/"),
  );
}

interface OverwriteBody {
  category?: unknown;
  channel?: unknown;
  role?: unknown;
  member?: unknown;
  kind?: unknown;
  permission?: unknown;
}

function overwritePlace(doc: ServerDoc, body: OverwriteBody | undefined): string {
  const found =
    doc.channels.find(({ id }) => id === body?.channel) ??
    doc.categories.find(({ id }) => id === body?.category);
  if (found === undefined) throw badRequest("Name a channel or a category of this server.");
  return found.place;
}
