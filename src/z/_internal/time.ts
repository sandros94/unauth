import { nowOf } from "../../_internal/shared.ts";
import type { UnauthError } from "../../error.ts";
import { malformed, optionInvalid } from "./errors.ts";

export function isTime(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export function assertTime(value: unknown): number {
  if (!isTime(value)) throw timeMalformed(value);
  return value;
}

export function timeMalformed(value: unknown): UnauthError<"ERR_AUTHZ_MALFORMED"> {
  return malformed("The time is not a number of seconds.", { what: "time", value });
}

export function clockSeconds(options?: { now?: () => number }): number {
  return assertTime(nowOf(options)() / 1000);
}

export interface ReadTimes {
  readonly latest: number;
  readonly earliest: number;
  readonly maxAge: number | undefined;
}

export function readTimes(options?: {
  now?: () => number;
  clockTolerance?: number;
  maxAge?: number;
}): ReadTimes {
  const tolerance = wholeSeconds("clockTolerance", options?.clockTolerance) ?? 0;
  const maxAge = wholeSeconds("maxAge", options?.maxAge);
  const time = clockSeconds(options);
  return { latest: time + tolerance, earliest: time - tolerance, maxAge };
}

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

function isWholeSeconds(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}
