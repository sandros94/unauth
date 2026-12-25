import { parseSync } from "rolldown/experimental";
import { configError } from "../../_internal/shared.ts";

export type SessionPlan = { opaque: boolean } | { external: ("read" | "create" | "replace")[] };

/** Read only the fields needed to choose runtime imports. Never run the application's server code here. */
export function inspectConfig(source: string, filename: string): SessionPlan {
  const { program, errors } = parseSync(filename, source);
  function invalid(message: string): never {
    throw configError(`${filename}: ${message}`, { prefix: "[unauth/nitro]" });
  }
  if (errors.length) invalid(errors.map((error) => error.message).join("\n"));
  const expression = program.body.find(
    (node) => node.type === "ExportDefaultDeclaration",
  )?.declaration;
  if (
    expression?.type !== "CallExpression" ||
    expression.callee.type !== "Identifier" ||
    expression.callee.name !== "defineUnauthConfig" ||
    expression.arguments.length !== 1
  ) {
    return invalid("Export default defineUnauthConfig({ session: { ... } }).");
  }
  type Argument = (typeof expression.arguments)[number];
  function fields(value: Argument | undefined, section: string) {
    if (value?.type !== "ObjectExpression")
      return invalid(`Use a named object literal for ${section}.`);
    const result = new Map<string, Argument>();
    for (const entry of value.properties) {
      if (entry.type !== "Property" || entry.computed || entry.kind !== "init")
        return invalid(`Use named fields without spreads or accessors in ${section}.`);
      const name =
        entry.key.type === "Identifier"
          ? entry.key.name
          : entry.key.type === "Literal"
            ? entry.key.value
            : undefined;
      if (typeof name !== "string" || result.has(name) || name === "__proto__")
        return invalid(`Expected unique named fields in ${section}.`);
      result.set(name, entry.value);
    }
    return result;
  }
  const root = fields(expression.arguments[0], "the configuration");
  for (const name of root.keys()) if (name !== "session") invalid(`Unknown section "${name}".`);
  const session = fields(root.get("session"), "session");
  if (session.has("external")) {
    if (session.size !== 1)
      invalid("Don't combine session.external with managed session settings.");
    const owner = fields(session.get("external"), "session.external");
    const external = (["read", "create", "replace"] as const).filter((name) => owner.has(name));
    if (owner.size !== external.length)
      invalid("Use only read, create or replace in session.external.");
    if (!owner.has("read") && (!owner.has("create") || owner.has("replace")))
      invalid("Provide external.read for replacement or external.create for sign-in.");
    return { external };
  }
  for (const name of session.keys()) {
    if (!["maxAge", "token", "name", "cookie", "store", "beforeReplace", "public"].includes(name))
      invalid(`Unknown session field "${name}". Set renewal under session.token.rolling.`);
  }
  if (!session.has("maxAge")) invalid("Provide session.maxAge for a managed session.");
  if (session.has("store") && session.has("beforeReplace"))
    invalid("Coordinate opaque replacement in the store, not beforeReplace.");
  return { opaque: session.has("store") };
}
