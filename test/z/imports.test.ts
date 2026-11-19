import { readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

const COMPILER = [
  "src/z/_internal/compile.ts",
  "src/z/_internal/fingerprint.ts",
  "src/z/_internal/sha256.ts",
  "src/z/_internal/implications.ts",
];

describe("what a program that only reads imports", () => {
  it.each([
    ["the reads of grants and the questions", "src/z/grants.ts"],
    ["a question asked of the statements", "src/z/ask.ts"],
    ["unpacking a catalog", "src/z/unpack.ts"],
  ])("%s: no file that checks or compiles a catalog", (_name, entry) => {
    const reached = walk(entry);
    expect(reached).toContain("src/z/_internal/compiled.ts");
    expect(reached.filter((file) => COMPILER.includes(file))).toEqual([]);
  });

  it("defining a catalog does reach them", () => {
    expect(walk("src/z/catalog.ts")).toEqual(expect.arrayContaining(COMPILER));
  });
});

/** Every file `entry` imports a value from, directly or not, by path from the repository root. */
function walk(entry: string): string[] {
  const seen = new Set<string>();
  const queue = [resolve(ROOT, entry)];
  for (let file = queue.pop(); file !== undefined; file = queue.pop()) {
    if (seen.has(file)) continue;
    seen.add(file);
    for (const specifier of valueImports(readFileSync(file, "utf8"))) {
      if (specifier.startsWith(".")) queue.push(resolve(dirname(file), specifier));
    }
  }
  return [...seen].map((file) => relative(ROOT, file)).toSorted();
}

/** The specifiers of the statements of `source` that import or re-export a value. */
function valueImports(source: string): string[] {
  const found: string[] = [];
  const statement = /^(?:import|export)\s+(?!type\b)[^;]*?\sfrom\s+"([^"]+)";/gms;
  for (const match of source.matchAll(statement)) {
    const names = /\{([^}]*)\}/s.exec(match[0])?.[1];
    const typesOnly =
      names !== undefined &&
      names
        .split(",")
        .map((name) => name.trim())
        .filter(Boolean)
        .every((name) => name.startsWith("type "));
    if (!typesOnly && match[1] !== undefined) found.push(match[1]);
  }
  return found;
}
