import type { Pattern, Permission } from "../types.ts";

const WORD = /^[a-z][a-z0-9_-]*$/;
const ROLE = /^(?:[A-Za-z_]|[0-9]+[A-Za-z_-])[A-Za-z0-9_-]*$/;

export function isWord(value: string): boolean {
  return WORD.test(value);
}

export function isRoleName(value: string): boolean {
  return ROLE.test(value);
}

export function isPermission(value: string): value is Permission {
  const colon = value.indexOf(":");
  return colon > 0 && isWord(value.slice(0, colon)) && isWord(value.slice(colon + 1));
}

export function matchingPatterns(permission: Permission): Pattern[] {
  const colon = permission.indexOf(":");
  return [permission, `${permission.slice(0, colon)}:*`, `*:${permission.slice(colon + 1)}`, "*"];
}

export function isPattern(value: string): boolean {
  if (value === "*") return true;
  if (value.startsWith("*:")) return isWord(value.slice(2));
  if (value.endsWith(":*")) return isWord(value.slice(0, -2));
  return isPermission(value);
}

export function readRoleEntry(entry: string): { value: string; subtract: boolean } | undefined {
  const subtract = entry.startsWith("-");
  const value = subtract ? entry.slice(1) : entry;

  return isRoleName(value) || isPattern(value) ? { value, subtract } : undefined;
}
