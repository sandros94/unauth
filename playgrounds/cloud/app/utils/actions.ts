import type { Question } from "unauth/z";
import type { Permission } from "#unauth/types";
import type { Resource, ResourceKind } from "#shared/types/cloud";

export const actions: Record<ResourceKind, readonly Permission[]> = {
  org: ["access:manage"],
  folder: ["resource:move", "access:manage"],
  project: ["build:run", "project:delete", "resource:move", "access:manage"],
  bucket: ["bucket:read", "bucket:write", "object:read", "access:manage"],
  service: ["service:deploy", "access:manage"],
  secret: ["secret:access", "access:manage"],
};

export function toActionQuestions(resources: readonly Resource[]): Question<Permission>[] {
  return resources.flatMap(({ kind, place }) =>
    actions[kind].map((permission) => ({ permission, place })),
  );
}
