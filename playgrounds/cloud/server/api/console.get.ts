import { defineHandler, getQuery } from "nuxt/server";
import { place, type PlaceKey } from "unauth/z";
import { db, GROUPS } from "../db";
import { type Permission, type Resource, withPolicy } from "../utils/access";
import { requireText } from "../utils/http";

const ACTIONS: Record<Resource["kind"], Permission[]> = {
  org: [],
  folder: ["resource:move"],
  project: ["resource:move", "build:run", "project:delete"],
  service: ["service:deploy"],
  secret: ["secret:access"],
  bucket: ["object:read", "bucket:read", "bucket:write"],
};

export default defineHandler((event) =>
  withPolicy(event, ({ catalog, answers }) => {
    const query = getQuery(event);
    const selected = query.id ? requireText(query.id) : undefined;
    // The console has one fixed tree of 21 resources. Deletion can only shrink it.
    const resources = db
      .prepare("SELECT id,kind,place FROM resources WHERE id<>'/' ORDER BY place")
      .all() as Resource[];
    const current = resources.find((node) => node.id === selected);
    const preview = current?.kind === "bucket" && catalog.permissions.includes("bucket:delete");
    const movable = current?.kind === "folder" || current?.kind === "project";
    const requests: { place: PlaceKey; permissions: Permission[] }[] = [
      { place: "/", permissions: ["role:manage"] },
    ];
    for (const node of resources) {
      const permissions: Permission[] = ["resource:read"];
      if (node === current) {
        permissions.push("access:manage", ...ACTIONS[node.kind]);
        if (preview) permissions.push("bucket:delete");
      } else if (movable && (node.kind === "org" || node.kind === "folder"))
        permissions.push("resource:move");
      requests.push({ place: node.place, permissions });
    }

    const can = answers(requests);
    const canEditRoles = can("role:manage", "/");
    const visible = resources.filter((node) => can("resource:read", node.place));
    const depths = new Map<string, number>();
    const nodes = visible.map(({ id, kind, place: key }) => {
      const parent = key.slice(0, key.lastIndexOf("/"));
      const depth = depths.get(parent) ?? 0;
      depths.set(key, depth + 1);
      return { id, kind, depth };
    });
    if (!current || !visible.includes(current)) return { nodes, canEditRoles, panel: null };

    const { id, kind, place: key } = current;
    const canManage = can("access:manage", key);
    const canList = kind === "bucket" && can("bucket:read", key);
    const parentKey = place(catalog, key).chain[1];
    const destinations =
      movable && can("resource:move", key)
        ? visible
            .filter(
              (node) =>
                (node.kind === "org" || node.kind === "folder") &&
                !place(catalog, node.place).chain.includes(key) &&
                node.place !== parentKey &&
                can("resource:move", node.place),
            )
            .map((node) => node.id)
        : [];

    const panel = {
      id,
      kind,
      canManage,
      destinations,
      canList,
      deletePreview: preview ? can("bucket:delete", key) : null,
      canUpload: kind === "bucket" && can("bucket:write", key),
      canOpen: kind === "bucket" && can("object:read", key),
      canReveal: kind === "secret" && can("secret:access", key),
      canBuild: kind === "project" && can("build:run", key),
      canDelete: kind === "project" && can("project:delete", key),
      canDeploy: kind === "service" && can("service:deploy", key),
      objects: canList ? readObjects(id) : [],
      history: kind === "project" || kind === "service" ? readHistory(id) : [],
      groups: kind === "org" && canManage ? readGroups() : [],
    };
    return { nodes, canEditRoles, panel };
  }),
);

function readObjects(id: string) {
  return db
    .prepare(
      "SELECT name,length(CAST(body AS BLOB)) AS bytes FROM objects WHERE bucket=? ORDER BY name LIMIT 32",
    )
    .all(id) as { name: string; bytes: number }[];
}

function readHistory(id: string) {
  return db
    .prepare(
      "SELECT id,actor,operation,at FROM operations WHERE resource=? ORDER BY id DESC LIMIT 20",
    )
    .all(id) as { id: number; actor: string; operation: string; at: number }[];
}

function readGroups() {
  const members = db
    .prepare("SELECT team,substr(member,6) AS name FROM memberships ORDER BY member")
    .all() as { team: string; name: string }[];
  return GROUPS.map((id) => ({
    id,
    members: members.filter((row) => row.team === id).map((row) => row.name),
  }));
}
