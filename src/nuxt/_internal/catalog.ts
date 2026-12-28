import { readFile } from "node:fs/promises";
import { dirname } from "node:path";
import { resolvePath } from "nuxt/kit";
import { parseSync } from "rolldown/experimental";
import { configError, isRecord } from "../../_internal/shared.ts";
import type { CatalogSource } from "../../nitro/_internal/config.ts";
import { prepareCatalog } from "../../z/catalog.ts";

type Source = Pick<CatalogSource, "filename" | "program">;
type Value =
  | CatalogSource["value"]
  | Extract<Source["program"]["body"][number], { type: "ExportDefaultDeclaration" }>["declaration"];

/** Follow only bindings used by the four catalog fields. Never import an application module. */
export async function staticCatalog(
  input: CatalogSource,
): Promise<{ json: string; files: string[] }> {
  const sources = new Map<string, Source>([[input.filename, input]]);
  const active = new Set<Value>();
  const data = await read(input.value, input, true);
  if (!isRecord(data) || !Object.hasOwn(data, "permissions")) invalid(input);

  return { json: JSON.stringify(prepareCatalog(data)), files: [...sources.keys()] };

  async function read(node: Value, source: Source, root = false): Promise<unknown> {
    if (
      node.type === "TSAsExpression" ||
      node.type === "TSSatisfiesExpression" ||
      node.type === "ParenthesizedExpression"
    )
      return read(node.expression, source, root);
    if (node.type === "Literal" && (typeof node.value === "string" || node.value === false))
      return node.value;
    if (node.type === "Identifier") {
      if (active.has(node)) invalid(source);
      active.add(node);
      const result = await binding(node.name, source, root);
      active.delete(node);
      return result;
    }
    if (node.type === "ArrayExpression") {
      const result: unknown[] = [];
      for (const element of node.elements) {
        if (!element) invalid(source);
        if (element.type === "SpreadElement") {
          const items = await read(element.argument, source);
          if (!Array.isArray(items)) invalid(source);
          for (const item of items) result.push(item);
        } else result.push(await read(element, source));
      }
      return result;
    }
    if (node.type === "ObjectExpression") {
      const fields = new Map<string, unknown>();
      for (const entry of node.properties) {
        if (entry.type === "SpreadElement") {
          const fieldsToAdd = await read(entry.argument, source, root);
          if (!isRecord(fieldsToAdd)) invalid(source);
          for (const [name, value] of Object.entries(fieldsToAdd)) fields.set(name, value);
          continue;
        }
        const name =
          entry.key.type === "Literal"
            ? entry.key.value
            : !entry.computed && entry.key.type === "Identifier"
              ? entry.key.name
              : undefined;
        if (typeof name !== "string" || (name === "__proto__" && !entry.computed)) invalid(source);
        if (root && !["permissions", "implies", "roles", "places"].includes(name)) continue;
        if (entry.kind !== "init") invalid(source);
        fields.set(name, await read(entry.value, source));
      }
      return Object.fromEntries(fields);
    }
    return invalid(source);
  }

  async function binding(
    name: string,
    source: Source,
    root: boolean,
    imported = false,
  ): Promise<unknown> {
    for (const statement of source.program.body) {
      if (imported && name === "default" && statement.type === "ExportDefaultDeclaration")
        return read(statement.declaration, source, root);
      if (imported && statement.type !== "ExportNamedDeclaration") continue;
      const declaration =
        statement.type === "ExportNamedDeclaration" ? statement.declaration : statement;
      if (declaration?.type === "VariableDeclaration" && declaration.kind === "const") {
        const item = declaration.declarations.find(
          (d) => d.id.type === "Identifier" && d.id.name === name,
        );
        if (item?.init) return read(item.init, source, root);
      }
      if (statement.type !== "ImportDeclaration" || statement.importKind === "type") continue;
      const specifier = statement.specifiers.find((s) => s.local.name === name);
      if (!specifier) continue;
      const target =
        specifier.type === "ImportDefaultSpecifier"
          ? "default"
          : specifier.type === "ImportSpecifier" &&
              specifier.importKind !== "type" &&
              specifier.imported.type === "Identifier"
            ? specifier.imported.name
            : undefined;
      if (!target) invalid(source);
      const dependency = await load(statement.source.value, source);
      return binding(target, dependency, root, true);
    }
    return invalid(source);
  }

  async function load(path: string, from: Source): Promise<Source> {
    const filename = await resolvePath(path, { cwd: dirname(from.filename) });
    const cached = sources.get(filename);
    if (cached) return cached;

    const text = await readFile(filename, "utf8").catch((cause: unknown) => {
      throw configError(`Cannot read catalog declarations from ${filename}.`, {
        prefix: "[unauth/nuxt]",
        cause,
      });
    });
    const { program, errors } = parseSync(filename, text);
    if (errors.length)
      throw configError(`${filename}: ${errors[0]?.message}`, { prefix: "[unauth/nuxt]" });

    const source = { filename, program };
    sources.set(filename, source);
    return source;
  }
}

function invalid(source: Source): never {
  throw configError(
    `${source.filename}: Declare authz.catalog with static permissions, arrays, objects and const bindings, or set unauth.authz to "server" for runtime declarations.`,
    { prefix: "[unauth/nuxt]" },
  );
}
