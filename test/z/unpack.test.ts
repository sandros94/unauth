import { beforeEach, describe, expect, it, vi } from "vitest";
import * as compile from "../../src/z/_internal/compile.ts";
import * as fingerprint from "../../src/z/_internal/fingerprint.ts";
import * as implications from "../../src/z/_internal/implications.ts";
import * as presets from "../../src/z/_internal/presets.ts";
import * as sha256 from "../../src/z/_internal/sha256.ts";
import * as structure from "../../src/z/_internal/structure.ts";
import { defineCatalog } from "../../src/z/catalog.ts";
import { could, issueGrants, rolesOf } from "../../src/z/grants.ts";
import { packCatalog } from "../../src/z/pack.ts";
import { unpackCatalog } from "../../src/z/unpack.ts";

vi.mock(import("../../src/z/_internal/compile.ts"), async (importOriginal) =>
  spied(await importOriginal()),
);
vi.mock(import("../../src/z/_internal/fingerprint.ts"), async (importOriginal) =>
  spied(await importOriginal()),
);
vi.mock(import("../../src/z/_internal/implications.ts"), async (importOriginal) =>
  spied(await importOriginal()),
);
vi.mock(import("../../src/z/_internal/presets.ts"), async (importOriginal) =>
  spied(await importOriginal()),
);
vi.mock(import("../../src/z/_internal/sha256.ts"), async (importOriginal) =>
  spied(await importOriginal()),
);
vi.mock(import("../../src/z/_internal/structure.ts"), async (importOriginal) =>
  spied(await importOriginal()),
);

const COMPILER = {
  compileCatalog: compile.compileCatalog,
  compileStructure: structure.compileStructure,
  readCatalogData: compile.readCatalogData,
  catalogFingerprint: fingerprint.catalogFingerprint,
  canonicalSegments: fingerprint.canonicalSegments,
  closeImplications: implications.closeImplications,
  resolvePresets: presets.resolvePresets,
  sha256: sha256.sha256,
};

const NOW = 1794214800;
const now = () => NOW * 1000;
const DATA = {
  permissions: ["report:list", "report:read", "report:write"],
  implies: { "report:write": ["report:read"], "report:read": ["report:list"] },
  presets: { viewer: ["report:read"], writer: ["viewer", "report:write"] },
  places: { "/": ["org"], "org": ["unit"] },
};

function calls(): Record<string, number> {
  return Object.fromEntries(
    Object.entries(COMPILER).map(([name, fn]) => [name, vi.mocked(fn).mock.calls.length]),
  );
}

const NONE = Object.fromEntries(Object.keys(COMPILER).map((name) => [name, 0]));

describe("unpackCatalog computes nothing", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("is watched: defining a catalog calls the compiler", () => {
    defineCatalog(DATA);
    const counted = calls();
    expect(counted.compileCatalog).toBe(1);
    expect(counted.catalogFingerprint).toBe(1);
    expect(counted.sha256).toBe(2);
    expect(counted.closeImplications).toBe(1);
    expect(counted.resolvePresets).toBe(1);
  });

  it("unpacks, and answers with what it unpacked, without calling the compiler", () => {
    const packed = JSON.parse(JSON.stringify(packCatalog(defineCatalog(DATA)))) as ReturnType<
      typeof packCatalog
    >;
    vi.clearAllMocks();
    const catalog = unpackCatalog(packed);
    const grants = issueGrants(
      catalog,
      { subject: "ada", statements: [{ kind: "assign", subject: "ada", value: "writer" }] },
      { now },
    );
    const question = { permission: "report:list", place: "/org=acme/unit=u7" };
    expect(could(catalog, grants, question, { now })).toMatchObject({ allowed: true });
    expect(rolesOf(catalog, grants, question, { now })).toEqual(["writer"]);
    expect(calls()).toEqual(NONE);
  });
});

function spied<T extends object>(module: T): T {
  return Object.fromEntries(
    Object.entries(module).map(([name, value]) => [
      name,
      typeof value === "function" ? vi.fn(value) : value,
    ]),
  ) as T;
}
