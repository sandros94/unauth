import type { CatalogData } from "../../../../../../src/z/catalog.ts";
import type { GrantsCase } from "../../types.ts";
import { ACME, MONDAY, type Written, readCase, reports, tabled } from "./_internal/model.ts";

/** An identifier the application keeps for a stored role, as it stands. */
const UUID = "3f2a9c1e-7b4d-4e8a-9f60-2c5d8e1b7a43";

/** `reports` with a second preset spelled `Writer`, which only reads. */
const twoWriters: CatalogData = {
  ...reports,
  presets: { writer: ["report:read", "report:write"], Writer: ["report:read"] },
};

/** Grants with a permission table, an allow of reading named by its position, and the stored role `7a`, which writes. */
const besidePosition: Written = {
  ...tabled,
  sr: { "7a": [1] },
  nt: { "0": { a: [[0]] }, "7a": { a: [[0]] } },
};

/** The same grants where `7a` gives nothing: only the position can read. */
const besideEmptyRole: Written = { ...besidePosition, sr: { "7a": [] } };

/**
 * Role names in grants (Section 7.1 and 8.4 of the model): any role name of Appendix C, compared
 * byte by byte, so `Writer` and `writer` are two roles. A name of digits alone is a position in
 * the permission table, never a role, and a role name is never digits alone, so neither is taken
 * for the other.
 */
export const nameCases: readonly GrantsCase[] = [
  ...named([
    [
      "stored-role-in-uppercase",
      "Ann's stored role `Analyst` reads reports at the organisation",
      { ...tabled, sr: { Analyst: [0] }, nt: { Analyst: { a: [[0]] } } },
      "report:read",
      "allowed",
    ],
    [
      "stored-role-in-another-case-than-its-entry",
      "A stored role `Analyst` beside an entry `analyst`: two names, and the entry names a role in no table",
      { ...tabled, sr: { Analyst: [0] } },
      "report:read",
      "denied",
    ],
    [
      "definition-names-another-case",
      "A stored analyst built on `Writer`, which is not the preset `writer`: it names a role in no table and gives nothing",
      { ...tabled, sr: { analyst: ["Writer"] } },
      "report:read",
      "denied",
    ],
    [
      "stored-role-named-by-uuid",
      "A stored role named by the UUID the application keeps for it reads reports",
      { ...tabled, sr: { [UUID]: [0] }, nt: { [UUID]: { a: [[0]] } } },
      "report:read",
      "allowed",
    ],
    [
      "stored-role-named-by-uuid-in-uppercase",
      "The same UUID in uppercase is another stored role: assigned the lowercase one, Ann does not write",
      {
        ...tabled,
        sr: { [UUID]: [0], [UUID.toUpperCase()]: [1] },
        nt: { [UUID]: { a: [[0]] } },
      },
      "report:write",
      "denied",
    ],
    [
      "stored-role-starting-with-underscore",
      "A stored role named `_ops` reads reports",
      { ...tabled, sr: { _ops: [0] }, nt: { _ops: { a: [[0]] } } },
      "report:read",
      "allowed",
    ],
    [
      "stored-role-of-one-character",
      "A stored role named `a` reads reports",
      { ...tabled, sr: { a: [0] }, nt: { a: { a: [[0]] } } },
      "report:read",
      "allowed",
    ],
    [
      "entry-by-digits-is-a-position",
      "An entry named `0` beside a stored role `7a` that gives nothing: read as the position of reading, which it allows",
      besideEmptyRole,
      "report:read",
      "allowed",
    ],
    [
      "role-starting-with-a-digit-is-a-role",
      "The stored role `7a` beside the entry `0`, which allows reading: read as a role, which writes",
      besidePosition,
      "report:write",
      "allowed",
    ],
    [
      "exclusion-of-a-role-starting-with-a-digit",
      "A stored lead of every report action less `-7a`: the role `7a`, never a position, so lead reads and does not write",
      {
        ...tabled,
        sr: { "7a": [1], "lead": ["report:*", "-7a"] },
        nt: { lead: { a: [[0]] } },
      },
      "report:write",
      "denied",
    ],
  ]),
  readCase(
    "name-preset-copies-in-two-cases",
    "Copies of the presets `writer` and `Writer`, Ann assigned `Writer`: she reads and does not write",
    {
      catalog: twoWriters,
      grants: {
        v: "1",
        ct: "$ct",
        at: MONDAY,
        pl: [ACME],
        pm: ["report:read", "report:write"],
        ps: { Writer: [0], writer: [0, 1] },
        nt: { Writer: { a: [[0]] } },
      },
      expect: "denied",
      diverged: null,
    },
    "report:write",
    ACME,
  ),
  readCase(
    "name-preset-by-name-in-another-case",
    "Presets by name, Ann assigned `Writer`: the catalog's `Writer` only reads, so she does not write",
    {
      catalog: twoWriters,
      grants: { v: "1", ct: "$ct", at: MONDAY, pl: [ACME], nt: { Writer: { a: [[0]] } } },
      expect: "denied",
      diverged: null,
    },
    "report:write",
    ACME,
  ),
];

function named(
  cases: readonly (readonly [string, string, Written, string, "allowed" | "denied"])[],
): GrantsCase[] {
  return cases.map(([id, title, grants, permission, expect]) =>
    readCase(
      `name-${id}`,
      title,
      { catalog: reports, grants, expect, diverged: null },
      permission,
      ACME,
    ),
  );
}
