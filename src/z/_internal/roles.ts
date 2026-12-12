import { isRecord } from "../../_internal/shared.ts";
import type { UnauthError } from "../../error.ts";
import type { StoredRole } from "../types.ts";
import type { CompiledCatalog, ResolvedRole } from "./compiled.ts";
import { malformed, roleInvalid } from "./errors.ts";
import { type EntryParts, readEntry } from "./grammar.ts";
import { expand, implying, removed } from "./permissions.ts";

export interface RoleBreak {
  readonly reason: "reference" | "cycle";
  readonly role: string;
  readonly reference: string;
}

export const NO_ROLE: ResolvedRole = Object.freeze({
  gives: new Set<string>(),
  withholds: new Set<string>(),
});

export type Referred<TNode> = ResolvedRole | RoleBreak | { readonly descend: TNode };

export interface RoleWalk<TNode> {
  open(node: TNode): readonly EntryParts[];
  refer(name: string, holder: TNode): Referred<TNode>;
  close(node: TNode, result: ResolvedRole | RoleBreak): void;
}

export function walkRoles<TNode>(
  catalog: CompiledCatalog,
  root: TNode,
  walk: RoleWalk<TNode>,
): ResolvedRole | RoleBreak {
  const parents: RoleFrame<TNode>[] = [];
  let frame = frameOf(root, walk.open(root));
  let returned: ResolvedRole | RoleBreak | undefined;
  for (;;) {
    let result: ResolvedRole | RoleBreak | undefined;
    if (returned !== undefined && frame.pending) {
      if (isBreak(returned)) result = returned;
      else addRole(catalog, frame, frame.pending, returned);
    }
    returned = undefined;
    let child: TNode | undefined;
    while (result === undefined && child === undefined) {
      const entry = frame.entries[frame.index];
      if (entry === undefined) {
        result = combined(frame);
        break;
      }
      frame.index++;
      if (entry.kind === "pattern") {
        addPattern(catalog, frame, entry);
        continue;
      }
      const referred = walk.refer(entry.name, frame.node);
      if ("descend" in referred) {
        frame.pending = entry;
        child = referred.descend;
      } else if (isBreak(referred)) result = referred;
      else addRole(catalog, frame, entry, referred);
    }
    if (child !== undefined) {
      parents.push(frame);
      frame = frameOf(child, walk.open(child));
      continue;
    }
    if (result === undefined) continue;
    walk.close(frame.node, result);
    const parent = parents.pop();
    if (!parent) return result;
    frame = parent;
    returned = result;
  }
}

export function isBreak(value: ResolvedRole | RoleBreak): value is RoleBreak {
  return "reason" in value;
}

export interface RoleReader {
  exists(name: string): boolean;
  resolve(name: string): ResolvedRole;
  resolveStored(role: StoredRole): ResolvedRole | RoleBreak;
}

export type RoleSource = (name: string) => ResolvedRole | StoredRole | undefined;

export function roleReader(catalog: CompiledCatalog, roles: unknown): RoleReader {
  const byName = indexRoles(roles);
  return readerOver(catalog, (name) => catalog.presets.get(name) ?? byName.get(name));
}

export function readerOver(catalog: CompiledCatalog, find: RoleSource): RoleReader {
  const memo = new Map<StoredRole, ResolvedRole | RoleBreak>();
  const visiting = new Set<StoredRole>();

  const walk: RoleWalk<StoredRole> = {
    open: (role) => {
      const entries = role.entries.map((entry) => {
        const parts = readEntry(entry);
        if (!parts) throw entryMalformed(entry);
        return parts;
      });
      visiting.add(role);
      return entries;
    },
    refer: (name, holder) => {
      const found = find(name);
      if (!found) return { reason: "reference", role: holder.name, reference: name };
      if (isResolved(found)) return found;
      if (visiting.has(found)) return { reason: "cycle", role: holder.name, reference: name };
      return memo.get(found) ?? { descend: found };
    },
    close: (role, result) => {
      visiting.delete(role);
      memo.set(role, result);
    },
  };
  const resolveStored = (role: StoredRole): ResolvedRole | RoleBreak =>
    memo.get(role) ?? walkRoles(catalog, role, walk);

  return {
    exists: (name) => find(name) !== undefined,
    resolve: (name) => {
      const found = find(name);
      if (!found) return NO_ROLE;
      if (isResolved(found)) return found;
      const result = resolveStored(found);
      return isBreak(result) ? NO_ROLE : result;
    },
    resolveStored,
  };
}

export function entryMalformed(entry: unknown): UnauthError<"ERR_AUTHZ_MALFORMED"> {
  return malformed("The role entry is not written in its one form.", {
    what: "entry",
    value: entry,
  });
}

export function askedRoleReader(catalog: CompiledCatalog, roles: unknown): RoleReader {
  if (roles !== undefined && !Array.isArray(roles)) throw rolesError(roles);
  const list: readonly unknown[] = roles ?? [];
  let byName: Map<string, unknown[]> | undefined;
  const stored = (name: string): StoredRole | undefined => {
    byName ??= namesOf(list);
    const found = byName.get(name);
    if (!found) return undefined;
    if (found.length > 1) {
      throw roleInvalid("Two stored roles have the same name.", {
        role: name,
        reason: "duplicate",
      });
    }
    const [role] = found;
    if (!isStoredRoleShape(role)) throw rolesError(role);
    return role;
  };
  return readerOver(catalog, (name) => catalog.presets.get(name) ?? stored(name));
}

export function referenceBreak(
  find: RoleSource,
  role: StoredRole,
  checked: Map<StoredRole, RoleBreak | undefined> = new Map(),
): RoleBreak | undefined {
  const visiting = new Set<StoredRole>();
  const open = (node: StoredRole): ReferenceFrame => {
    const names: string[] = [];
    for (const entry of node.entries) {
      const parts = readEntry(entry);
      if (!parts) throw entryMalformed(entry);
      if (parts.kind === "role") names.push(parts.name);
    }
    visiting.add(node);
    return { node, names, index: 0 };
  };
  const stack = [open(role)];
  for (let frame = stack.at(-1); frame; frame = stack.at(-1)) {
    const name = frame.names[frame.index];
    frame.index++;
    let result: RoleBreak | undefined;
    if (name !== undefined) {
      const found = find(name);
      if (found && isResolved(found)) continue;
      if (!found) result = { reason: "reference", role: frame.node.name, reference: name };
      else if (visiting.has(found)) {
        result = { reason: "cycle", role: frame.node.name, reference: name };
      } else if (checked.has(found)) result = checked.get(found);
      else {
        stack.push(open(found));
        continue;
      }
      if (result === undefined) continue;
    }
    for (const ended of result ? stack.splice(0) : [stack.pop() ?? frame]) {
      visiting.delete(ended.node);
      checked.set(ended.node, result);
    }
    if (result || stack.length === 0) return result;
  }
  return undefined;
}

export function indexRoles(roles: unknown): Map<string, StoredRole> {
  const byName = new Map<string, StoredRole>();
  if (roles === undefined) return byName;
  if (!Array.isArray(roles)) throw rolesError(roles);
  for (const role of roles) {
    if (!isStoredRoleShape(role)) throw rolesError(role);
    if (byName.has(role.name)) {
      throw roleInvalid("Two stored roles have the same name.", {
        role: role.name,
        reason: "duplicate",
      });
    }
    byName.set(role.name, role);
  }
  return byName;
}

interface ReferenceFrame {
  readonly node: StoredRole;
  readonly names: readonly string[];
  index: number;
}

function namesOf(roles: readonly unknown[]): Map<string, unknown[]> {
  const byName = new Map<string, unknown[]>();
  for (const role of roles) {
    if (!isRecord(role) || typeof role.name !== "string") continue;
    const found = byName.get(role.name);
    if (found) found.push(role);
    else byName.set(role.name, [role]);
  }
  return byName;
}

interface RoleFrame<TNode> {
  readonly node: TNode;
  readonly entries: readonly EntryParts[];
  index: number;
  pending: EntryParts | undefined;
  readonly includes: Set<string>;
  readonly excludes: Set<string>;
  readonly referenced: ResolvedRole[];
  readonly forbidden: Set<string>;
}

function frameOf<TNode>(node: TNode, entries: readonly EntryParts[]): RoleFrame<TNode> {
  return {
    node,
    entries,
    index: 0,
    pending: undefined,
    includes: new Set(),
    excludes: new Set(),
    referenced: [],
    forbidden: new Set(),
  };
}

function addPattern(catalog: CompiledCatalog, frame: RoleFrame<unknown>, entry: EntryParts): void {
  const set = entry.exclude ? removed(catalog, entry.name) : expand(catalog, entry.name);
  for (const permission of set) (entry.exclude ? frame.excludes : frame.includes).add(permission);
}

function addRole(
  catalog: CompiledCatalog,
  frame: RoleFrame<unknown>,
  entry: EntryParts,
  role: ResolvedRole,
): void {
  if (entry.exclude) {
    for (const permission of role.gives) {
      frame.excludes.add(permission);
      for (const above of implying(catalog, permission)) frame.excludes.add(above);
    }
  } else {
    frame.referenced.push(role);
    for (const permission of role.withholds) frame.forbidden.add(permission);
  }
}

function combined(frame: RoleFrame<unknown>): ResolvedRole {
  const { includes, excludes, referenced, forbidden } = frame;
  const gives = new Set<string>(includes);
  for (const role of referenced) {
    for (const permission of role.gives) if (!forbidden.has(permission)) gives.add(permission);
  }
  for (const permission of excludes) gives.delete(permission);
  const withholds = new Set<string>(excludes);
  for (const permission of forbidden) if (!includes.has(permission)) withholds.add(permission);
  return { gives, withholds };
}

function isResolved(value: ResolvedRole | StoredRole): value is ResolvedRole {
  return "gives" in value;
}

function isStoredRoleShape(value: unknown): value is StoredRole {
  if (!isRecord(value)) return false;
  const { name, entries } = value;
  return (
    typeof name === "string" &&
    Array.isArray(entries) &&
    entries.every((entry) => typeof entry === "string")
  );
}

function rolesError(value: unknown) {
  return malformed("The stored roles are not in their one form.", { what: "roles", value });
}
