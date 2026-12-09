import type { StatementKind, StoredRole } from "unauth/z";
import type { ResourceKind } from "#shared/types/cloud";

export const seedResources: [kind: ResourceKind, id: string, name: string, parent?: string][] = [
  ["org", "acme", "Acme"],
  ["folder", "eng", "Engineering", "acme"],
  ["folder", "web", "Web", "eng"],
  ["project", "web-prod", "Web production", "web"],
  ["bucket", "site", "site", "web-prod"],
  ["service", "frontend", "frontend", "web-prod"],
  ["secret", "web-token", "web-token", "web-prod"],
  ["project", "web-stage", "Web staging", "web"],
  ["bucket", "stage-site", "stage-site", "web-stage"],
  ["service", "stage-frontend", "stage-frontend", "web-stage"],
  ["folder", "data", "Data", "eng"],
  ["project", "analytics", "Analytics", "data"],
  ["bucket", "warehouse", "warehouse", "analytics"],
  ["secret", "db-pass", "db-pass", "analytics"],
  ["folder", "ops", "Operations", "acme"],
  ["project", "infra", "Infrastructure", "ops"],
  ["bucket", "tf-state", "tf-state", "infra"],
  ["service", "gateway", "gateway", "infra"],
  ["secret", "tf-token", "tf-token", "infra"],
  ["project", "sandbox", "Sandbox", "acme"],
  ["bucket", "scratch", "scratch", "sandbox"],
];

export const seedGroups: [id: string, name: string, place: string, members: string[]][] = [
  [
    "group:acme",
    "Acme staff",
    "acme",
    ["olivia", "sam", "erin", "mia", "rita", "pia", "wes", "dora", "max"],
  ],
  ["group:web-team", "Web team", "acme", ["wes"]],
  ["group:contractors", "Contractors", "acme", ["carl", "cora"]],
];

export const seedStatements: [kind: StatementKind, subject: string, value: string, at: string][] = [
  ["assign", "user:olivia", "owner", "acme"],
  ["allow", "user:olivia", "role:manage", "/"],
  ["allow", "user:sam", "access:manage", "acme"],
  ["assign", "group:acme", "viewer", "acme"],
  ["assign", "user:erin", "editor", "eng"],
  ["assign", "group:contractors", "viewer", "eng"],
  ["deny", "group:contractors", "secret:access", "acme"],
  ["assign", "user:carl", "editor", "web-prod"],
  ["assign", "user:cora", "editor", "web-prod"],
  ["assign", "user:mia", "operator", "ops"],
  ["assign", "user:rita", "release-manager", "web"],
  ["assign", "user:pia", "release-manager", "web-stage"],
  ["assign", "group:web-team", "editor", "web"],
  ["assign", "user:dora", "editor", "data"],
];

export const seedRoles: StoredRole[] = [
  { name: "release-manager", entries: ["deployer", "bucket:read"] },
];

export const seedObjects: [bucket: string, name: string, body: string][] = [
  ["site", "index.html", "<h1>Acme</h1>"],
  ["site", "robots.txt", "User-agent: *"],
  ["stage-site", "index.html", "<h1>Acme (staging)</h1>"],
  ["warehouse", "events-2026-11.csv", "day,visits\n2026-11-01,1204"],
  ["tf-state", "terraform.tfstate", '{ "version": 4 }'],
];

export const seedSecrets: [secret: string, value: string][] = [
  ["web-token", "wt_4f9c2a"],
  ["db-pass", "correct horse battery staple"],
  ["tf-token", "tf_81be07"],
];
