import { configError, isRecord } from "../../_internal/shared.ts";
import type { OpaqueCredential, OpaqueSessionRecord, OpaqueSessionTimes } from "../opaque-store.ts";

/** Durations in milliseconds. An omitted deadline imposes no bound. */
export interface Lifetimes {
  maxAge?: number;
  idle?: number;
  tokenAge?: number;
  rolling?: true | number;
}

export function earliest(a: number | undefined, b: number | undefined): number | undefined {
  return a === undefined ? b : b === undefined ? a : Math.min(a, b);
}

/** Keep callers from editing the clocks or version that authorize the next operation. */
export function sessionSnapshot<TData>(
  record: OpaqueSessionRecord<TData>,
): OpaqueSessionRecord<TData> {
  return Object.freeze({ ...record, credential: Object.freeze({ ...record.credential }) });
}

export function hasEnded(record: OpaqueSessionRecord<unknown>, now: number): boolean {
  return record.expiresAt !== undefined && record.expiresAt <= now;
}

export function newRecord<TData extends object>(
  data: TData,
  settings: Lifetimes & { generateId: () => string; prefix: string },
  now: number,
): OpaqueSessionRecord<TData> {
  if (!isRecord(data)) throw new TypeError(`${settings.prefix} Provide a session data object.`);
  const id = settings.generateId();
  if (typeof id !== "string" || !id)
    throw configError('A session\'s "generateId" must return a non-empty string.', {
      prefix: settings.prefix,
    });
  const absoluteExpiresAt = deadline(now, settings.maxAge);
  const credential = issue(settings, absoluteExpiresAt, now);
  const idleExpiresAt = deadline(now, settings.idle);
  return {
    id,
    createdAt: now,
    updatedAt: now,
    version: 0,
    absoluteExpiresAt,
    idleExpiresAt,
    credential,
    expiresAt: earliest(credential.expiresAt, idleExpiresAt),
    data,
  };
}

export function isRollDue(
  record: OpaqueSessionRecord<unknown>,
  settings: Lifetimes,
  now: number,
): boolean {
  const { rolling } = settings;
  const { issuedAt, expiresAt } = record.credential;
  return (
    rolling !== undefined &&
    expiresAt !== undefined &&
    expiresAt !== record.absoluteExpiresAt &&
    now > issuedAt &&
    (rolling === true || now - issuedAt >= rolling)
  );
}

export function nextCredential(
  record: OpaqueSessionRecord<unknown>,
  settings: Lifetimes,
  now: number,
  renew: boolean,
): OpaqueCredential {
  if (!renew || settings.tokenAge === undefined) return { ...record.credential, issuedAt: now };
  return issue(settings, record.absoluteExpiresAt, now);
}

export function timesAt(
  record: OpaqueSessionRecord<unknown>,
  options: { now: number; credential: OpaqueCredential; idle?: number },
): OpaqueSessionTimes {
  const { now, credential, idle } = options;
  const idleExpiresAt =
    idle === undefined ? record.idleExpiresAt : Math.max(record.idleExpiresAt ?? now, now + idle);
  const expiresAt = earliest(
    record.absoluteExpiresAt,
    earliest(credential.expiresAt, idleExpiresAt),
  );
  return { version: record.version + 1, updatedAt: now, idleExpiresAt, expiresAt };
}

function issue(
  settings: Lifetimes,
  absoluteExpiresAt: number | undefined,
  issuedAt: number,
): OpaqueCredential {
  return {
    issuedAt,
    expiresAt: earliest(absoluteExpiresAt, deadline(issuedAt, settings.tokenAge)),
  };
}

function deadline(now: number, duration: number | undefined): number | undefined {
  return duration === undefined ? undefined : now + duration;
}
