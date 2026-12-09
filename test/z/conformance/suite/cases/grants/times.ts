import type { GrantsCase } from "../../types.ts";
import {
  ACME,
  FRIDAY_MIDNIGHT,
  MONDAY,
  type Written,
  YEAR_9999,
  readCase,
  reports,
  zoe,
} from "./_internal/model.ts";

/** Sue's own allow of writing at the organisation, until half a second past Friday midnight. */
const writesUntilJustAfterMidnight: Written = {
  ...zoe,
  nt: { "report:write": { a: [[0, FRIDAY_MIDNIGHT + 0.5]] } },
};

/** Kim, allowed every report action, suspended from writing until half a second past Friday midnight. */
const suspendedUntilJustAfterMidnight: Written = {
  ...zoe,
  nt: { "report:*": { a: [[0]] }, "report:write": { d: [[0, FRIDAY_MIDNIGHT + 0.5]] } },
};

/**
 * Times in grants (Section 2 of the model): a time is a `NumericDate`, any number of seconds, a
 * fraction, a time before 1970 and one past the year 9999 included, compared as numbers, and the
 * time of a read may fall between two seconds as an end or a time of issue may. A count of
 * milliseconds is a time too, of a far future: an engine cannot tell the unit. What is not a number
 * is malformed (Section 8.4).
 */
export const timeCases: readonly GrantsCase[] = [
  ...read([
    [
      "issued-at-a-fraction-read-at-the-whole-second",
      "Zoe's grants issued half a second past Monday 09:00, read at 09:00: issued in the future",
      { ...zoe, at: MONDAY + 0.5 },
      MONDAY,
      "report:read",
      "ERR_AUTHZ_GRANTS_TIME (future)",
    ],
    [
      "issued-at-a-fraction-read-a-second-later",
      "The same grants read at 09:00:01: answered",
      { ...zoe, at: MONDAY + 0.5 },
      MONDAY + 1,
      "report:read",
      "allowed",
    ],
    [
      "issued-at-a-fraction-read-a-quarter-before",
      "The same grants read a quarter of a second before their issue: issued in the future",
      { ...zoe, at: MONDAY + 0.5 },
      MONDAY + 0.25,
      "report:read",
      "ERR_AUTHZ_GRANTS_TIME (future)",
    ],
    [
      "issued-at-a-fraction-read-at-it",
      "The same grants read at the very time of their issue: answered",
      { ...zoe, at: MONDAY + 0.5 },
      MONDAY + 0.5,
      "report:read",
      "allowed",
    ],
    [
      "issued-at-a-fraction-read-a-quarter-after",
      "The same grants read a quarter of a second after their issue: answered",
      { ...zoe, at: MONDAY + 0.5 },
      MONDAY + 0.75,
      "report:read",
      "allowed",
    ],
    [
      "issued-before-1970",
      "Grants whose time of issue is a second before 1970: a time, read since",
      { ...zoe, at: -1 },
      MONDAY,
      "report:read",
      "allowed",
    ],
    [
      "issued-past-the-year-9999",
      "Grants whose time of issue is past the year 9999: a time, and in the future",
      { ...zoe, at: YEAR_9999 + 1 },
      MONDAY,
      "report:read",
      "ERR_AUTHZ_GRANTS_TIME (future)",
    ],
    [
      "allow-ending-at-a-fraction-just-before",
      "Sue's allow ends half a second past Friday midnight: at midnight it counts",
      writesUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT,
      "report:write",
      "allowed",
    ],
    [
      "allow-ending-at-a-fraction-next-second",
      "The same allow at a second past midnight: ended",
      writesUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 1,
      "report:write",
      "denied",
    ],
    [
      "deny-ending-at-a-fraction-just-before",
      "Kim's suspension ends half a second past Friday midnight: at midnight it blocks",
      suspendedUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT,
      "report:write",
      "denied",
    ],
    [
      "deny-ending-at-a-fraction-next-second",
      "The same suspension at a second past midnight: lifted, she writes",
      suspendedUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 1,
      "report:write",
      "allowed",
    ],
    [
      "allow-ending-at-a-fraction-a-quarter-before",
      "Sue's allow a quarter of a second before its end: it counts",
      writesUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 0.25,
      "report:write",
      "allowed",
    ],
    [
      "allow-ending-at-a-fraction-at-it",
      "Sue's allow at the very time of its end: ended",
      writesUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 0.5,
      "report:write",
      "denied",
    ],
    [
      "allow-ending-at-a-fraction-a-quarter-after",
      "Sue's allow a quarter of a second after its end: ended",
      writesUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 0.75,
      "report:write",
      "denied",
    ],
    [
      "deny-ending-at-a-fraction-a-quarter-before",
      "Kim's suspension a quarter of a second before its end: it blocks",
      suspendedUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 0.25,
      "report:write",
      "denied",
    ],
    [
      "deny-ending-at-a-fraction-at-it",
      "Kim's suspension at the very time of its end: lifted, she writes",
      suspendedUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 0.5,
      "report:write",
      "allowed",
    ],
    [
      "deny-ending-at-a-fraction-a-quarter-after",
      "Kim's suspension a quarter of a second after its end: lifted",
      suspendedUntilJustAfterMidnight,
      FRIDAY_MIDNIGHT + 0.75,
      "report:write",
      "allowed",
    ],
    [
      "end-in-milliseconds",
      "Zoe's allow ends at Friday midnight counted in milliseconds: a time of a far future, live",
      { ...zoe, nt: { "report:*": { a: [[0, FRIDAY_MIDNIGHT * 1000]] } } },
      FRIDAY_MIDNIGHT + 1,
      "report:read",
      "allowed",
    ],
    [
      "end-before-1970",
      "Zoe's allow ends a second before 1970: a time, ended long ago",
      { ...zoe, nt: { "report:*": { a: [[0, -1]] } } },
      MONDAY,
      "report:read",
      "denied",
    ],
  ]),
];

function read(
  cases: readonly (readonly [string, string, Written, number, string, GrantsCase["expect"]])[],
): GrantsCase[] {
  return cases.map(([id, title, grants, at, permission, expect]) =>
    readCase(
      `time-${id}`,
      title,
      { catalog: reports, grants, expect, at, diverged: told(expect) },
      permission,
      ACME,
    ),
  );
}

function told(expect: GrantsCase["expect"]): GrantsCase["diverged"] {
  return expect === "allowed" || expect === "denied" || expect === "not-covered" ? null : expect;
}
