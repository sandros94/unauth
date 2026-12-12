import { isRecord } from "../../../_internal/shared.ts";
import type { UnauthError } from "../../../error.ts";
import type { StoredRole, ValidationIssue } from "../../types.ts";
import type { CompiledCatalog } from "../compiled.ts";
import { malformed, permissionUnknown, roleInvalid, roleNameMalformed } from "../errors.ts";
import { isRoleName, readEntry } from "../grammar.ts";
import { issueOf } from "./issue.ts";
import { expand } from "../permissions.ts";
import { entryMalformed, isBreak, readerOver } from "../roles.ts";

export function roleIssues(
  catalog: CompiledCatalog,
  role: unknown,
  roles: ReadonlyMap<string, StoredRole>,
): ValidationIssue[] {
  if (!isRecord(role)) return [issueOf(shapeError(role), [])];
  const { name, entries } = role;
  const form: ValidationIssue[] = [];
  const found: ValidationIssue[] = [];
  if (!isRoleName(name)) form.push(issueOf(roleNameMalformed(name), ["name"]));
  if (!Array.isArray(entries)) return [...form, issueOf(shapeError(role), ["entries"])];
  const refer = referenceCheck(catalog, name, roles);
  for (const [index, entry] of entries.entries()) {
    const parts = readEntry(entry);
    const path = ["entries", index];
    if (!parts) {
      form.push(issueOf(entryMalformed(entry), path));
    } else if (parts.kind === "pattern") {
      if (expand(catalog, parts.name).size === 0) {
        found.push(issueOf(permissionUnknown(parts.name), path));
      }
    } else {
      const broken = refer(parts.name);
      if (broken) found.push(issueOf(broken, path));
    }
  }
  return [...form, ...found];
}

function referenceCheck(
  catalog: CompiledCatalog,
  name: unknown,
  roles: ReadonlyMap<string, StoredRole>,
): (reference: string) => UnauthError<"ERR_AUTHZ_ROLE_INVALID"> | undefined {
  const own = isRoleName(name) ? name : unusedName(catalog, roles);
  const role = typeof name === "string" ? name : "";
  const replaced: StoredRole = { name: own, entries: [own] };
  const reader = readerOver(
    catalog,
    (found) => catalog.presets.get(found) ?? (found === own ? replaced : roles.get(found)),
  );
  return (reference) => {
    const result = reader.resolveStored({ name: own, entries: [reference] });
    if (!isBreak(result)) return undefined;
    const message =
      result.reason === "cycle"
        ? "The role's references form a cycle."
        : "The role references a role that is neither a preset nor a stored role.";
    return roleInvalid(message, { role, reason: result.reason, reference: result.reference });
  };
}

function unusedName(catalog: CompiledCatalog, roles: ReadonlyMap<string, StoredRole>): string {
  let candidate = "x";
  while (roles.has(candidate) || catalog.presets.has(candidate)) candidate += "x";
  return candidate;
}

function shapeError(value: unknown) {
  return malformed("The role is not in its shape.", { what: "role", value });
}
