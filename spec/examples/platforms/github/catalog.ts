import { HTTPError } from "h3";
import { defineCatalog } from "unauth/z";

export const EDITOR = ["repo:triage", "repo:write"] as const;
const REPOSITORY_ROLES = [
  "read",
  "triage",
  "write",
  "maintain",
  "admin",
  "release-manager",
] as const;

export const CATALOG = {
  permissions: [
    "repo:read",
    ...EDITOR,
    "repo:maintain",
    "repo:admin",
    "internal-repo:read",
    "branch-protection:bypass",
    "ruleset:bypass",
    "rules:manage",
    "access:manage",
    "member:manage",
    "enterprise:manage",
  ],
  implies: {
    "repo:admin": ["repo:maintain"],
    "repo:maintain": ["repo:write"],
    "repo:write": ["repo:triage"],
    "repo:triage": ["repo:read"],
    "repo:read": ["internal-repo:read"],
  },
  roles: {
    "read": ["repo:read"],
    "triage": ["repo:triage"],
    "write": ["repo:write"],
    "maintain": ["repo:maintain"],
    "admin": ["repo:admin", "rules:manage", "branch-protection:bypass", "access:manage"],
    "owner": ["admin", "member:manage"],
    "enterprise-owner": ["enterprise:manage"],
    "release-manager": ["write", "branch-protection:bypass"],
  },
  places: { "/": ["enterprise"], "enterprise": ["org"], "org": ["repo"], "repo": ["ruleset"] },
} as const;
export const catalog = defineCatalog(CATALOG);
export type Permission = (typeof CATALOG.permissions)[number];

export function requireRole(value: unknown) {
  const role = REPOSITORY_ROLES.find((name) => name === value);
  if (!role) throw new HTTPError({ status: 400, message: "Choose a repository role." });
  return role;
}
