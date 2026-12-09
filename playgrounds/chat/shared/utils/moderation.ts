import type { Statement } from "unauth/z";
import type { Permission } from "#unauth/types";

export const MODERATION_PERMISSIONS = [
  "member:kick",
  "member:timeout",
  "role:manage",
  "channel:manage",
] as const satisfies readonly Permission[];

export const OVERWRITE_KINDS = [
  "allow",
  "deny",
  "exclude",
] as const satisfies readonly Statement["kind"][];

export const OVERWRITE_PERMISSIONS = [
  "channel:view",
  "message:read",
  "message:send",
  "reaction:add",
  "thread:send",
] as const satisfies readonly Permission[];
