import { describe, expect, expectTypeOf, it } from "vitest";
import { UnauthError } from "../../src/error.ts";
import {
  type PreparedPlace,
  defineCatalog,
  place,
  prepareCatalog,
  read,
} from "../../src/z/index.ts";

const catalog = defineCatalog({
  permissions: ["file:read", "file:edit"],
  places: {
    "/": ["drive"],
    "drive": ["folder", "file", "album"],
    "folder": ["folder", "file"],
    "album": ["track"],
    "*": ["media"],
  },
});
const auth = read(catalog);
const drive = "main";
const file = "a/b%20";

describe("place", () => {
  it("prepares the same target from ordered named segments, a tag or a stored key", () => {
    const folders = ["photos", "été 1"] as const;
    const key = "/drive=main/folder=photos/folder=%C3%A9t%C3%A9%201/file=a%2Fb%2520";
    const chain = [
      key,
      "/drive=main/folder=photos/folder=%C3%A9t%C3%A9%201",
      "/drive=main/folder=photos",
      "/drive=main",
      "/",
    ];
    const targets = [
      auth.place({ drive }, { folder: folders }, { file }),
      auth.place`/drive=${drive}/folder=${folders}/file=${file}`,
      auth.place(key),
      place(catalog, { drive }, { folder: "photos" }, { folder: "été 1" }, { file }),
      place(catalog)`/drive=main/folder=${folders}/file=${file}`,
      place(catalog, key),
    ];
    for (const target of targets) {
      expectTypeOf(target).toEqualTypeOf<PreparedPlace>();
      expect(target).toEqual({ key, chain });
      expect(Object.isFrozen(target)).toBe(true);
      expect(Object.isFrozen(target.chain)).toBe(true);
      expect(target.chain).toBe(target.chain);
    }
  });

  it("uses the original place across ordinary and prepared questions without trusting copies", () => {
    const folders = ["private"];
    const target = place(catalog, { drive }, { folder: folders }, { file });
    folders.pop();
    const row = { subject: "a", kind: "assign", value: "file:read", place: "/drive=main" } as const;
    const evidence = { subject: "a", rules: [row] };
    const access = auth.with(evidence);
    expect(access.could("file:read", target).by).toBe(row);
    expect(access.can(auth.related(["file:edit", "file:read"]), target)).toEqual([false, true]);
    const denied = auth.with({
      ...evidence,
      rules: [row, { ...row, kind: "deny", place: "/drive=main/folder=private" }],
    });
    expect(denied.can("file:read", target)).toBe(false);
    expect(denied.can("file:read", target.key)).toBe(false);
    expect(() => denied.can("file:read", { ...target, chain: ["/drive=main"] })).toThrow(/place/);
    expect(() => denied.can("file:read", structuredClone(target))).toThrow(/place/);
    const other = read(prepareCatalog(catalog)).with(evidence);
    expect(other.can("file:read", target)).toBe(true);
    expect(other.can("file:read", target.key)).toBe(true);
    expect(() => other.can("file:read", { ...target })).toThrow(/place/);
  });

  it("checks prepared questions and targets under the receiving reader's catalog", () => {
    const target = auth.place({ drive }, { folder: "private" }, { file });
    const question = auth.related(["file:read", "file:edit", "file:read"]);
    const rules = [
      { subject: "a", kind: "assign", value: "file:edit", place: "/drive=main" },
    ] as const;
    const direct = { subject: "a", rules };
    const grants = auth.issue(direct, [{ permissions: question.input, target: target.key }]);
    const shared = read(catalog);
    const changed = read(
      defineCatalog({
        permissions: catalog.permissions,
        implies: { "file:edit": ["file:read"] },
      }),
    );
    const restricted = read(
      defineCatalog({
        permissions: catalog.permissions,
        places: { "/": ["drive"], "drive": ["file"] },
      }),
    );
    const removed = read(defineCatalog({ permissions: ["file:read"] }));

    for (const input of [
      direct,
      { subject: "a", grants },
      { subject: "a", rules: [], branches: [{ grants }] },
    ]) {
      expect(shared.with(input).can(question, target)).toEqual([false, true, false]);
      expect(changed.with(input).can(question, target)).toEqual([true, true, true]);
      expect(changed.with(input).could(question, target)[0]?.by?.value).toBe("file:edit");
      expect(() => restricted.with(input).can(question, target)).toThrow(
        expect.objectContaining({
          code: "ERR_AUTHZ_PLACE_OUTSIDE",
          cause: { place: target.key, level: "folder" },
        }),
      );
      expect(() => removed.with(input).can(question, target)).toThrow(
        expect.objectContaining({ code: "ERR_AUTHZ_PERMISSION_UNKNOWN" }),
      );
      expect(auth.with(input).can(question, target)).toEqual([false, true, false]);
    }
  });

  it("allows levels to repeat through an intermediate level", () => {
    const nested = defineCatalog({
      permissions: [],
      places: { "/": ["a"], "a": ["b"], "b": ["a"] },
    });
    expect(place(nested, "/a=1/b=2/a=3").chain).toEqual(["/a=1/b=2/a=3", "/a=1/b=2", "/a=1", "/"]);
  });

  it("expands a list only at a repeatable level and checks the actual path when it is empty", () => {
    expect(auth.place({ drive }, { folder: [] }, { file }).key).toBe("/drive=main/file=a%2Fb%2520");
    expect(auth.place`/drive=${drive}/folder=${[]}`.key).toBe("/drive=main");
    expect(auth.place({ media: ["a", "b"] }).chain).toEqual(["/media=a/media=b", "/media=a", "/"]);
    expect(() => auth.place`/drive=${drive}/file=${[]}`).toThrow(UnauthError);
    expect(() => auth.place`/folder=${[]}`).toThrow(UnauthError);
    const strict = read(
      defineCatalog({
        permissions: [],
        places: { "/": ["drive"], "drive": ["folder"], "folder": ["folder", "file"] },
      }),
    );
    expect(strict.place({ drive }, { folder: ["a"] }, { file }).chain).toHaveLength(4);
    const folders: string[] = [];
    // @ts-expect-error An empty list would put file immediately under drive.
    expect(() => strict.place({ drive }, { folder: folders }, { file })).toThrow(/outside/);
    expect(() => strict.place`/drive=${drive}/folder=${folders}/file=${file}`).toThrow(/outside/);
  });

  it("checks every parent, not just the final segment", () => {
    // @ts-expect-error Cannot start at file.
    expect(() => auth.place({ file })).toThrow(/outside/);
    // @ts-expect-error A folder cannot follow an album.
    expect(() => place(catalog, { drive }, { album: "a" }, { folder: "b" }, { file })).toThrow(
      /outside/,
    );
    // @ts-expect-error Unknown child.
    expect(() => auth.place({ drive }, { photo: "a" })).toThrow(/outside/);
    // @ts-expect-error Exactly one level per argument.
    expect(() => auth.place({ drive }, { folder: "a", file })).toThrow(/place/);
    // @ts-expect-error Each segment requires an identifier.
    expect(() => auth.place({ drive }, { file: undefined })).toThrow(UnauthError);
    // @ts-expect-error Values are raw strings, not numbers.
    expect(() => auth.place`/drive=${42}`).toThrow(/value/);
    expect(() => auth.place`/file=${file}`).toThrow(/outside/);
    expect(() => auth.place`/drive=${drive}/folder=${[""]}`).toThrow(/value/);
    expect(() => auth.place`/drive=${drive}tail`).toThrow(/place/);
    expect(() => auth.place`/drive=prefix${drive}`).toThrow(/place/);
    expect(() => auth.place`/${"drive"}=${drive}`).toThrow(/place/);
  });

  it("requires the next level to fit every possible parent", () => {
    function fromParent(parent: { folder: string } | { album: string }) {
      // @ts-expect-error A file can follow a folder but not an album.
      return auth.place({ drive }, parent, { file });
    }
    expect(() => fromParent({ album: "a" })).toThrowError(
      expect.objectContaining({
        code: "ERR_AUTHZ_PLACE_OUTSIDE",
        cause: { place: "/drive=main/album=a/file=a%2Fb%2520", level: "file" },
      }),
    );
    expect(fromParent({ folder: "a" }).key).toBe("/drive=main/folder=a/file=a%2Fb%2520");
  });

  it("refuses ambiguous segments even without a declared hierarchy", () => {
    const open = defineCatalog({ permissions: [] });
    const two = { drive, file };
    const malformed = expect.objectContaining({
      code: "ERR_AUTHZ_MALFORMED",
      status: 400,
      cause: { field: "place" },
    });
    // @ts-expect-error A variable with multiple levels is still ambiguous.
    expect(() => auth.place(two)).toThrowError(malformed);
    // @ts-expect-error An open catalog does not change the segment syntax.
    expect(() => place(open, two)).toThrowError(malformed);
    // @ts-expect-error Each argument needs a level.
    expect(() => place(open, {})).toThrowError(malformed);
    expect(() => place(open)`//folder=${[]}`).toThrowError(malformed);
    expect(() => place(open)`/folder=${[]}/`).toThrowError(malformed);
  });

  it("encodes only the octets outside the literal alphabet", () => {
    const value = "aAZ09-._~!$&'()*+,;=:@/ é?#%";
    const first = place(catalog, { drive: value });
    expect(first.key).toBe("/drive=aAZ09-._~!$&'()*+,;=:@%2F%20%C3%A9%3F%23%25");
    expect(auth.place`/drive=${value}`).toEqual(first);
    expect(auth.place("/").chain).toEqual(["/"]);
  });

  it.each([
    "",
    "//",
    "/a=",
    "/a=x/",
    "/A=a",
    "/a=é",
    "/a=%2f",
    "/a=%41",
    "/a=%",
    "/a=%FF",
    "/a=%ED%A0%80",
    "/a=%3A",
    "/a=\ud800",
  ])("refuses %j instead of repairing it", (key) => {
    expect(() => place(catalog, key)).toThrow(UnauthError);
    expect(() => place(defineCatalog({ permissions: [] }), key)).toThrow(UnauthError);
  });

  it("checks the whole spelling before reporting a level outside the structure", () => {
    const root = defineCatalog({ permissions: [], places: false });
    for (const structure of [catalog, root]) {
      expect(() => place(structure, "/org=x/item=A")).toThrow(
        expect.objectContaining({
          code: "ERR_AUTHZ_PLACE_OUTSIDE",
          cause: { level: "org", place: "/org=x/item=A" },
        }),
      );
      expect(() => place(structure, "/org=x/item=%41")).toThrow(
        expect.objectContaining({ code: "ERR_AUTHZ_MALFORMED" }),
      );
    }
  });

  it("distinguishes no structure, a closed structure and no places", () => {
    const open = defineCatalog({ permissions: [] });
    expect(place(open, { b: "2" }).chain).toEqual(["/b=2", "/"]);
    expect(() => auth.place("/b=2")).toThrow(/outside/);
    expect(() => auth.place("/drive=d/drive=d")).toThrow(/outside/);
    const root = defineCatalog({ permissions: [], places: false });
    expect(place(root)`/`.key).toBe("/");
    // @ts-expect-error No named levels exist in a root-only catalog.
    expect(() => place(root, { drive })).toThrow(/outside/);
    expect(() => place(root, "/a=1")).toThrow(/outside/);
    expect(() => place(open, { a: "\ud800" })).toThrow(/value/);
    expect(() => place(open, { a: "" })).toThrow(/value/);
    expect(() => place(open, { A: "x" })).toThrow(/level/);
    expect(() => place(prepareCatalog(catalog), { unknown: "a" })).toThrow(/outside/);
  });
});
