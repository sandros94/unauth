import { decisionIndex, decisionKey, type PublicDecision } from "../../_internal/decisions.ts";
import { configError, isRecord } from "../../_internal/shared.ts";
import { defineCatalog, hasPermission, indexOfCatalog } from "../../z/catalog.ts";
import { createReader } from "../../z/decision.ts";
import { coverageFor, grantSchedule, validateGrants } from "../../z/grants.ts";
import { chainFor, type PlaceBuilder, type PreparedPlace } from "../../z/place.ts";
import { checkPermission } from "../../z/question.ts";
import { subjectKey } from "../../z/rules.ts";
import type { CatalogData, Decision, Permission, Subject } from "../../z/types.ts";

// Nuxt's JSON serialization widens grant tuples. Validate the received snapshot before using it.
export type AccessInput<P extends Permission> = {
  subject?: Subject;
  decisions?: readonly PublicDecision<P>[];
  grants?: unknown;
};

type Options = { place?: string | PreparedPlace };
type Clock = (changes: readonly number[]) => number;
type Check<P extends Permission> = (permission: P, options?: Options) => Decision | undefined;

interface BrowserReader<C extends CatalogData, P extends Permission = C["permissions"][number]> {
  place: PlaceBuilder<ReturnType<typeof defineCatalog<C>>>;
  isPermission(value: unknown): value is P;
  select(view: AccessInput<P> | null | undefined, now: Clock): Check<P>;
}

/** Prepare the vocabulary once. Bind each independent view without reading any other view. */
export function browserReader<const C extends CatalogData>(data: C): BrowserReader<C> {
  type Name = C["permissions"][number];
  const catalog = defineCatalog(data);
  const { patterns } = indexOfCatalog(catalog);
  const reader = createReader(catalog);
  const isPermission = (value: unknown): value is Name => hasPermission(catalog, value);

  function select(view: AccessInput<Name> | null | undefined, now: Clock): Check<Name> {
    if (view !== undefined && view !== null && !isRecord(view))
      invalid("Supply a public access view or omit it.");
    const { subject, grants, decisions } = view ?? {};
    if (view && grants === undefined && decisions === undefined)
      invalid("Supply grants, decisions or both in the public access view.");
    if (subject !== undefined) subjectKey(subject);
    if (grants !== undefined) validateGrants(grants);
    const changes = grants ? grantSchedule(grants) : [];
    const answers =
      decisions === undefined
        ? undefined
        : decisionIndex({ isPermission, place: reader.place }, decisions);

    return (permission, { place = "/" } = {}) => {
      checkPermission(patterns, permission);
      const chain = chainFor(catalog, place);
      const key = typeof place === "string" ? place : place.key;
      const answer = answers?.get(decisionKey(permission, key));

      if (answer) {
        // Inspect coverage, not a live grant answer. An unrelated snapshot may have expired.
        if (grants && coverageFor(grants, chain)?.has(permission) !== false)
          invalid("Choose either grants or a decision for this permission and place.");
        return { allowed: answer.allowed };
      }

      if (!grants || subject === undefined) return undefined;
      return reader.with({ subject, grants, at: now(changes) }).could(permission, place);
    };
  }

  return { place: reader.place, isPermission, select };
}

/** Fetch and AsyncData require an explicit answer, not the truthiness of a decision. */
export function canLoad(access: unknown): boolean {
  if (typeof access !== "function") invalid("Supply an access getter for this loader.");
  const answer: unknown = access();
  if (answer !== undefined && typeof answer !== "boolean")
    invalid("Return true, false or undefined from the synchronous access getter.");
  return answer === true;
}

function invalid(message: string): never {
  throw configError(message, { prefix: "[unauth/nuxt]" });
}

/** One browser timer per app. Only the next boundary of a checked view can move it earlier. */
export function accessClock(invalidate: () => void): { now: Clock; stop(): void } {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let deadline = Infinity;

  function stop() {
    clearTimeout(timer);
    timer = undefined;
    deadline = Infinity;
  }

  function now(changes: readonly number[]) {
    const at = Date.now() / 1000;
    const next = changes.find((time) => time > at);
    if (next !== undefined && next < deadline) {
      stop();
      deadline = next;
      timer = setTimeout(
        () => {
          stop();
          invalidate();
        },
        Math.min(2_147_483_647, Math.ceil((next - at) * 1000)),
      );
    }
    return at;
  }

  return { now, stop };
}
