import type { CatalogData } from "../../../../../../src/z/catalog.ts";
import type { GrantsCase } from "../../types.ts";
import {
  ACME,
  DAY,
  MONDAY,
  type Written,
  diverged,
  readCase,
  reports,
  zoe,
} from "./_internal/model.ts";

const GLOBEX = "/org=globex";
/** Fifteen minutes, the delay an application might accept between a write and the grants. */
const FIFTEEN_MINUTES = 900;
/** When Zoe's grants, issued on Monday at 09:00, are fifteen minutes old. */
const BOUND = MONDAY + FIFTEEN_MINUTES;
/** Thirty seconds, a clock tolerance an application might give between its servers. */
const HALF_A_MINUTE = 30;

/** `reports` before exporting left it. */
const withExport: CatalogData = {
  ...reports,
  permissions: ["report:export", "report:read", "report:write"],
};

/** Zoe's grants for the organisation alone. */
const acmeAtNine: Written = { ...zoe, bs: [ACME] };

/** A set for another organisation, issued ten minutes later. */
const globexLater: Written = {
  v: "1",
  ct: "$ct",
  at: MONDAY + 600,
  bs: [GLOBEX],
  pl: [GLOBEX],
  nt: { "report:read": { a: [[0]] } },
};

/**
 * Grants read under the maximum age the application gives a read, as `maxAge` (Section 8.3 of the
 * model), the delay it accepts between a write and the grants that tell of it (Section 8.5). Under
 * a maximum age `M` grants answer while their time of issue plus `M` is later than the time of the
 * read, as a statement that ends then is live, and are refused as too old otherwise, by a read,
 * by `diverged` alone and by the whole validation. A clock tolerance moves that end later by as
 * much. With none given, grants are never refused for their age.
 */
export const ageCases: readonly GrantsCase[] = [
  aged(
    "answered-before-the-bound",
    "Zoe's grants a second before they are fifteen minutes old: answered",
    {
      grants: zoe,
      at: BOUND - 1,
      maxAge: FIFTEEN_MINUTES,
      expect: "allowed",
    },
  ),
  aged("refused-at-the-bound", "The same grants at fifteen minutes old exactly: too old", {
    grants: zoe,
    at: BOUND,
    maxAge: FIFTEEN_MINUTES,
    expect: "ERR_AUTHZ_GRANTS_TIME (old)",
  }),
  aged("refused-after-the-bound", "The same grants a day later: too old", {
    grants: zoe,
    at: MONDAY + DAY,
    maxAge: FIFTEEN_MINUTES,
    expect: "ERR_AUTHZ_GRANTS_TIME (old)",
  }),
  aged(
    "tolerance-answers-past-the-bound",
    "The same grants at fifteen minutes old, under a clock tolerance of thirty seconds: answered",
    {
      grants: zoe,
      at: BOUND,
      maxAge: FIFTEEN_MINUTES,
      clockTolerance: HALF_A_MINUTE,
      expect: "allowed",
    },
  ),
  aged(
    "tolerance-answers-a-second-before-its-bound",
    "The same grants twenty-nine seconds past fifteen minutes old, under a clock tolerance of thirty seconds: answered",
    {
      grants: zoe,
      at: BOUND + HALF_A_MINUTE - 1,
      maxAge: FIFTEEN_MINUTES,
      clockTolerance: HALF_A_MINUTE,
      expect: "allowed",
    },
  ),
  aged(
    "tolerance-refused-at-its-bound",
    "The same grants thirty seconds past fifteen minutes old, under a clock tolerance of thirty seconds: too old",
    {
      grants: zoe,
      at: BOUND + HALF_A_MINUTE,
      maxAge: FIFTEEN_MINUTES,
      clockTolerance: HALF_A_MINUTE,
      expect: "ERR_AUTHZ_GRANTS_TIME (old)",
    },
  ),
  aged("none-given", "Zoe's grants a year old, read with no maximum age: answered", {
    grants: zoe,
    at: MONDAY + 365 * DAY,
    expect: "allowed",
  }),
  aged(
    "zero-at-issue",
    "Zoe's grants at their very time of issue under a maximum age of 0: too old",
    {
      grants: zoe,
      at: MONDAY,
      maxAge: 0,
      expect: "ERR_AUTHZ_GRANTS_TIME (old)",
    },
  ),
  aged(
    "issued-at-a-fraction",
    "Grants issued half a second past 09:00, read at fifteen minutes past under a maximum age of fifteen minutes: half a second short of it, answered",
    {
      grants: { ...zoe, at: MONDAY + 0.5 },
      at: BOUND,
      maxAge: FIFTEEN_MINUTES,
      expect: "allowed",
    },
  ),
  aged("issued-at-a-fraction-next-second", "The same grants a second later: too old", {
    grants: { ...zoe, at: MONDAY + 0.5 },
    at: BOUND + 1,
    maxAge: FIFTEEN_MINUTES,
    expect: "ERR_AUTHZ_GRANTS_TIME (old)",
  }),
  aged(
    "issued-at-a-fraction-a-quarter-short",
    "The same grants a quarter of a second before they are fifteen minutes old: answered",
    {
      grants: { ...zoe, at: MONDAY + 0.5 },
      at: BOUND + 0.25,
      maxAge: FIFTEEN_MINUTES,
      expect: "allowed",
    },
  ),
  aged(
    "issued-at-a-fraction-at-the-age",
    "The same grants fifteen minutes old to the half second: too old",
    {
      grants: { ...zoe, at: MONDAY + 0.5 },
      at: BOUND + 0.5,
      maxAge: FIFTEEN_MINUTES,
      expect: "ERR_AUTHZ_GRANTS_TIME (old)",
    },
  ),
  aged(
    "read-a-quarter-short-of-the-age",
    "Grants issued at 09:00, read a quarter of a second before they are fifteen minutes old: answered",
    {
      grants: zoe,
      at: BOUND - 0.25,
      maxAge: FIFTEEN_MINUTES,
      expect: "allowed",
    },
  ),
  aged(
    "future-before-too-old",
    "Grants read a second before their issue under a maximum age of 0: issued in the future, checked first",
    {
      grants: zoe,
      at: MONDAY - 1,
      maxAge: 0,
      expect: "ERR_AUTHZ_GRANTS_TIME (future)",
    },
  ),
  aged(
    "format-before-too-old",
    "Grants of another format revision, too old as well: of another format, checked first",
    {
      grants: { ...zoe, v: "2" },
      at: MONDAY + DAY,
      maxAge: FIFTEEN_MINUTES,
      expect: "ERR_AUTHZ_GRANTS_FORMAT",
    },
  ),
  readCase(
    "age-under-another-catalog",
    "Grants issued while exporting was declared, too old: refused by a read and by diverged alone, which tells nothing",
    {
      catalog: reports,
      issuedUnder: withExport,
      grants: zoe,
      at: BOUND,
      maxAge: FIFTEEN_MINUTES,
      expect: "ERR_AUTHZ_GRANTS_TIME (old)",
      diverged: "ERR_AUTHZ_GRANTS_TIME (old)",
    },
    "report:read",
    ACME,
  ),
  readCase(
    "age-under-another-catalog-answered",
    "The same grants a second before the bound: answered, and the first segment told",
    {
      catalog: reports,
      issuedUnder: withExport,
      grants: zoe,
      at: BOUND - 1,
      maxAge: FIFTEEN_MINUTES,
      expect: "allowed",
      diverged: diverged(["permissions"]),
    },
    "report:read",
    ACME,
  ),
  readCase(
    "age-one-set-too-old",
    "Two sets read together, the one for the organisation issued at 09:00 and one for another issued at 09:10, at 09:15 under a maximum age of fifteen minutes: the first is too old, and the read refuses though the other covers the target",
    {
      catalog: reports,
      grants: [acmeAtNine, globexLater],
      at: BOUND,
      maxAge: FIFTEEN_MINUTES,
      expect: "ERR_AUTHZ_GRANTS_TIME (old)",
      diverged: "ERR_AUTHZ_GRANTS_TIME (old)",
    },
    "report:read",
    GLOBEX,
  ),
  readCase(
    "age-every-set-young-enough",
    "The same two sets a second earlier: answered from the set that covers the target",
    {
      catalog: reports,
      grants: [acmeAtNine, globexLater],
      at: BOUND - 1,
      maxAge: FIFTEEN_MINUTES,
      expect: "allowed",
      diverged: null,
    },
    "report:read",
    GLOBEX,
  ),
];

function aged(
  id: string,
  title: string,
  read: Pick<GrantsCase, "grants" | "at" | "expect"> &
    Partial<Pick<GrantsCase, "maxAge" | "clockTolerance">>,
): GrantsCase {
  const { expect } = read;
  const told =
    expect === "allowed" || expect === "denied" || expect === "not-covered" ? null : expect;
  return readCase(
    `age-${id}`,
    title,
    { catalog: reports, ...read, diverged: told },
    "report:read",
    ACME,
  );
}
