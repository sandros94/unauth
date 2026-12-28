import { createError, type RequestEvent } from "nuxt/server";
import { defineCatalog, read, type PlaceKey, type Rule } from "unauth/z";
import { sessionRead } from "#unauth/server";
import { db } from "../db";
import type { seedResources } from "../db/seed";
import { forbidden, preventCaching } from "./http";

export const PRESETS = {
  viewer: ["*:read"],
  editor: ["viewer", "bucket:write", "build:run", "service:deploy", "secret:access"],
  deployer: ["resource:read", "build:run", "service:deploy"],
  operator: ["*", "-access:manage", "-role:manage"],
  owner: ["*"],
};

const PERMISSIONS = [
  "resource:read",
  "resource:move",
  "bucket:read",
  "bucket:write",
  "object:read",
  "build:run",
  "service:deploy",
  "secret:access",
  "project:delete",
  "access:manage",
  "role:manage",
] as const;
export type Permission = (typeof PERMISSIONS)[number] | "bucket:delete";

export type Resource = {
  id: string;
  kind: (typeof seedResources)[number][0];
  place: PlaceKey;
};

export function createCatalog(roles: Record<string, string[]>) {
  return defineCatalog({
    permissions:
      process.env.CLOUD_CATALOG === "next" ? [...PERMISSIONS, "bucket:delete"] : PERMISSIONS,
    places: {
      "/": ["org"],
      "org": ["folder", "project"],
      "folder": ["folder", "project"],
      "project": ["bucket", "service", "secret"],
    },
    implies: { "bucket:write": ["bucket:read"] },
    roles: { ...PRESETS, ...roles },
  });
}

export async function withPolicy<T>(
  event: RequestEvent,
  operation: (policy: ReturnType<typeof readPolicy>) => T,
) {
  preventCaching(event);
  const session = await sessionRead(event);
  if (!session) throw createError({ status: 401, message: "Sign in to open the console." });

  // No awaits while the shared connection holds a snapshot or a write lock.
  db.exec(event.req.method === "GET" ? "BEGIN" : "BEGIN IMMEDIATE");
  try {
    const result = operation(readPolicy(session.user.name));
    if (result instanceof Promise) throw new Error("SQLite operations must be synchronous.");
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

export function requireResource(id: string) {
  const resource = db
    .prepare("SELECT id,kind,place FROM resources WHERE id=? AND id<>'/'")
    .get(id) as Resource | undefined;
  if (!resource)
    throw createError({ status: 404, message: "Resource not found. Refresh the tree." });
  return resource;
}

function readPolicy(name: string) {
  const rows = db.prepare("SELECT name,entries FROM roles ORDER BY name").all() as {
    name: string;
    entries: string;
  }[];
  const roles = Object.fromEntries(
    rows.map((row) => [row.name, JSON.parse(row.entries) as string[]]),
  );
  const catalog = createCatalog(roles);
  const auth = read(catalog);
  const subject = `user:${name}`;
  const at = Date.now() / 1000;

  function answers(requests: { place: PlaceKey; permissions: Permission[] }[]) {
    const selection = new Map<PlaceKey, Set<string>>();
    for (const { place, permissions } of requests) {
      const question = auth.related(permissions);
      for (const key of auth.place(place).chain) {
        const values = selection.get(key) ?? new Set<string>();
        for (const value of question.values) values.add(value);
        selection.set(key, values);
      }
    }

    const lookup = Object.fromEntries(Array.from(selection, ([key, values]) => [key, [...values]]));
    const rules = db
      .prepare(`
      SELECT r.subject,r.kind,r.value,p.place
      FROM json_each(?) AS targets
      JOIN resources p ON p.place=targets.key
      JOIN rules r ON r.resource=p.id
      WHERE r.subject IN (SELECT ? UNION ALL SELECT team FROM memberships WHERE member=?)
        AND r.value IN (SELECT value FROM json_each(targets.value))
        AND (r.expiresAt IS NULL OR r.expiresAt>?)
    `)
      .all(JSON.stringify(lookup), subject, subject, at) as {
      subject: string;
      kind: Rule["kind"];
      value: string;
      place: PlaceKey;
    }[];
    const access = auth.with({ subject, rules, at });

    return (permission: Permission, place: PlaceKey) => {
      if (
        !requests.some(
          (request) => request.place === place && request.permissions.includes(permission),
        )
      )
        throw new Error("Select evidence for this permission and place first.");
      return access.can(permission, place);
    };
  }

  function assertAccess(permission: Permission, place: PlaceKey) {
    const can = answers([{ place, permissions: [permission] }]);
    if (!can(permission, place)) throw forbidden();
  }

  return { name, subject, roles, catalog, at, answers, assertAccess };
}
