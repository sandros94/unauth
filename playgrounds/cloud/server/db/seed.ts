import type { Rule } from "unauth/z";

export const seedResources = [
  ["org", "acme"],
  ["folder", "eng", "acme"],
  ["folder", "web", "eng"],
  ["project", "web-prod", "web"],
  ["bucket", "site", "web-prod"],
  ["service", "frontend", "web-prod"],
  ["secret", "web-token", "web-prod"],
  ["project", "web-stage", "web"],
  ["bucket", "stage-site", "web-stage"],
  ["service", "stage-frontend", "web-stage"],
  ["folder", "data", "eng"],
  ["project", "analytics", "data"],
  ["bucket", "warehouse", "analytics"],
  ["secret", "db-pass", "analytics"],
  ["folder", "ops", "acme"],
  ["project", "infra", "ops"],
  ["bucket", "tf-state", "infra"],
  ["service", "gateway", "infra"],
  ["secret", "tf-token", "infra"],
  ["project", "sandbox", "acme"],
  ["bucket", "scratch", "sandbox"],
] as const;

export const seedGroups: [id: string, members: string[]][] = [
  ["group:acme", ["olivia", "sam", "erin", "mia", "rita", "pia", "wes", "dora", "max"]],
  ["group:web-team", ["wes"]],
  ["group:contractors", ["carl", "cora"]],
];

export const seedStatements: [kind: Rule["kind"], subject: string, value: string, at: string][] = [
  ["assign", "user:olivia", "owner", "acme"],
  ["assign", "user:olivia", "role:manage", "/"],
  ["assign", "user:sam", "access:manage", "acme"],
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

export const seedObjects: [bucket: string, name: string, body: string][] = [
  ["site", "index.html", "<h1>Acme</h1>"],
  ["site", "robots.txt", "User-agent: *"],
  ["stage-site", "index.html", "<h1>Acme (staging)</h1>"],
  ["warehouse", "events-2026-11.csv", "day,visits\n2026-11-01,1204"],
  ["tf-state", "terraform.tfstate", '{ "version": 4 }'],
];

export const seedSecrets: [secret: string, value: string][] = [
  ["web-token", "example web token"],
  ["db-pass", "example database password"],
  ["tf-token", "example infrastructure token"],
];
