import type { Duration } from "unjwt/session";
import { computeDurationInSeconds } from "unjwt/utils";
import { nowOf } from "../../_internal/shared.ts";
import type { UnauthError } from "../../error.ts";
import { malformed, optionInvalid } from "./errors.ts";

/**
 * Whether `value` is a time: a `NumericDate`, any finite number of seconds since the epoch,
 * fractions and times before it included. A count of milliseconds is one too, of a far future.
 */
export function isTime(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/** `value` when it is a time, else `ERR_AUTHZ_MALFORMED`. */
export function assertTime(value: unknown): number {
  if (!isTime(value)) throw timeMalformed(value);
  return value;
}

/** `ERR_AUTHZ_MALFORMED` (`time`) for a value that is not a time. */
export function timeMalformed(value: unknown): UnauthError<"ERR_AUTHZ_MALFORMED"> {
  return malformed("The time is not a number of seconds.", { what: "time", value });
}

/**
 * The time of one call: the clock read once, in seconds, with the fraction its milliseconds give.
 * A clock that does not read a finite number is `ERR_AUTHZ_MALFORMED`.
 */
export function clockSeconds(options?: { now?: () => number }): number {
  return assertTime(nowOf(options)() / 1000);
}

/** The times one read of grants checks their time of issue against. */
export interface ReadTimes {
  /** The time of the read plus the clock tolerance: a time of issue later than it is in the future. */
  readonly latest: number;
  /** The time of the read less the clock tolerance: an end not later than it has passed. */
  readonly earliest: number;
  /** The maximum age, in seconds, `undefined` for none. */
  readonly maxAge: number | undefined;
}

/**
 * The times of one read of grants, from the clock read once, its clock tolerance `T`, in whole
 * seconds, and its maximum age, a duration of whole seconds: `latest`, the time plus `T`, and
 * `earliest`, the time less `T`, at which items are live and at which grants are too old once
 * their time of issue plus the maximum age has passed.
 *
 * @throws `ERR_UNAUTH_CONFIG_INVALID` for a tolerance that is not a non-negative whole number of
 * seconds or a maximum age that is not a non-negative duration in whole seconds, and
 * `ERR_AUTHZ_MALFORMED` for a clock that does not read a time.
 */
export function readTimes(options?: {
  now?: () => number;
  clockTolerance?: number;
  maxAge?: Duration;
}): ReadTimes {
  const tolerance = wholeSeconds("clockTolerance", options?.clockTolerance) ?? 0;
  const maxAge = durationSeconds("maxAge", options?.maxAge);
  const time = clockSeconds(options);
  return { latest: time + tolerance, earliest: time - tolerance, maxAge };
}

/** Whether something that ends at `expiresAt`, or never when absent, is still live at time `t`. */
export function isLive(expiresAt: number | undefined, t: number): boolean {
  return expiresAt === undefined || expiresAt > t;
}

function wholeSeconds(name: string, value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (!isWholeSeconds(value)) {
    throw optionInvalid(name, "a non-negative whole number of seconds", value);
  }
  return value;
}

function durationSeconds(name: string, value: unknown): number | undefined {
  if (value === undefined) return undefined;
  const seconds = typeof value === "string" ? writtenSeconds(value) : value;
  if (!isWholeSeconds(seconds)) {
    throw optionInvalid(
      name,
      'a non-negative duration in whole seconds, such as 300 or "5m"',
      value,
    );
  }
  return seconds;
}

function isWholeSeconds(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function writtenSeconds(value: string): number | undefined {
  try {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the parser refuses a string that is no duration
    return computeDurationInSeconds(value as Duration);
  } catch {
    return undefined;
  }
}
