import { isRecord } from "../../../_internal/shared.ts";
import type { Diverged } from "../../types.ts";
import type { CompiledCatalog } from "../compiled.ts";
import { isPattern, isPermission, isRoleName, sortedUnique } from "../grammar.ts";
import { type GrantsHead, own, ownList, shapeError } from "./form.ts";
import { readDefinitions, readTable } from "./validate.ts";

export function divergedOf(
  catalog: CompiledCatalog,
  sets: readonly GrantsHead[],
): Diverged | undefined {
  if (sets.every((set) => set.ct === catalog.fingerprint)) return undefined;
  const fingerprint = catalog.fingerprint.split(".");
  const segments = SEGMENTS.filter((_, index) =>
    sets.some((set) => set.ct.split(".")[index] !== fingerprint[index]),
  );
  if (segments.length === 0) return undefined;
  const permissions: string[] = [];
  const presets: string[] = [];
  for (const { grants } of sets) {
    const table = readTable(ownList(grants, "pm"));
    const permissionAt = (index: number) => table?.[index];
    const copies = readDefinitions(own(grants, "ps"), permissionAt);
    const stored = readDefinitions(own(grants, "sr"), permissionAt);
    for (const permission of table ?? namedPermissions(grants)) {
      if (!catalog.permissions.has(permission)) permissions.push(permission);
    }
    for (const [name, entries] of copies) {
      const declared = catalog.presetEntries.get(name);
      if (!declared || !sameSet(entries, declared)) presets.push(name);
    }
    for (const [name, entries] of stored) {
      const declared = catalog.presetEntries.get(name);
      if (declared && !sameSet(entries, declared)) presets.push(name);
    }
  }
  return { segments, permissions: sortedUnique(permissions), presets: sortedUnique(presets) };
}

const SEGMENTS: Diverged["segments"] = ["permissions", "presets"];

function namedPermissions(grants: Record<string, unknown>): string[] {
  const nt = own(grants, "nt");
  if (!isRecord(nt)) throw shapeError(nt);
  const names = Object.keys(nt);
  for (const name of names) if (!isPattern(name) && !isRoleName(name)) throw shapeError(name);
  return names.filter(isPermission);
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const left = new Set(a);
  const right = new Set(b);
  return left.size === right.size && [...left].every((entry) => right.has(entry));
}
