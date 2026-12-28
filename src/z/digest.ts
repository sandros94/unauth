import { hash } from "unsecure/hash";
import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { malformed } from "./_internal/refuse.ts";

const SECTIONS = ["permissions", "implies", "roles", "places"] as const;
// The last base64url character of 32 bytes has four data bits and two zero bits.
const SHA256 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

/** A top-level declaration, not a list of the decisions affected by a change. */
export type CatalogSection = (typeof SECTIONS)[number];

/** Compares declarations only. A match proves neither authenticity nor evidence freshness. */
export interface DigestVerification {
  matches: boolean;
  /** The baseline supplied by the application. */
  expected: string;
  /** The current catalog digest in the same format as the baseline. */
  actual: string;
  /** Present only for a section digest. Empty when all sections match. */
  changed?: readonly CatalogSection[];
}

/**
 * Hash a prepared catalog's declarations with SHA-256, ignoring order and application fields.
 * Returns 43 unpadded base64url characters, or four such hashes joined by dots with `sections`.
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for an unprepared catalog.
 */
export async function digest(catalog: Catalog, options?: { sections?: boolean }): Promise<string> {
  indexOfCatalog(catalog);

  // Catalog preparation already deduplicates lists and removes empty maps and child lists.
  // All names are ASCII and none is an integer key, so insertion order preserves byte order.
  const declarations = {
    implies: sortedLists(catalog.implies),
    permissions: catalog.permissions.length
      ? catalog.permissions.toSorted(compareAscii)
      : undefined,
    places: catalog.places === false ? false : sortedLists(catalog.places),
    roles: sortedLists(catalog.roles),
  };
  if (!options?.sections) return fingerprint(declarations);

  const parts = await Promise.all(SECTIONS.map((key) => fingerprint({ [key]: declarations[key] })));
  return parts.join(".");
}

/**
 * Compare a prepared catalog with a previously saved `digest`. A mismatch is a result, not a refusal.
 * The application decides whether to proceed, migrate or select evidence again.
 * @throws `ERR_AUTHZ_MALFORMED` for a malformed digest or `ERR_AUTHZ_CATALOG_INVALID` for an unprepared catalog.
 */
export async function verify(catalog: Catalog, expected: string): Promise<DigestVerification> {
  if (typeof expected !== "string") malformed("digest");
  const parts = expected.split(".", SECTIONS.length + 1);
  const sections = parts.length === SECTIONS.length;
  if ((!sections && parts.length !== 1) || !parts.every((part) => SHA256.test(part))) {
    malformed("digest");
  }

  const actual = await digest(catalog, { sections });
  const result = { matches: actual === expected, expected, actual };
  if (!sections) return result;

  const current = actual.split(".");
  const changed = SECTIONS.filter((_, i) => parts[i] !== current[i]);
  return { ...result, changed };
}

function sortedLists(lists: Readonly<Record<string, readonly string[]>> | undefined) {
  if (!lists) return undefined;
  return Object.fromEntries(
    Object.entries(lists)
      .toSorted(([a], [b]) => compareAscii(a, b))
      .map(([key, entries]) => [key, entries.toSorted(compareAscii)]),
  );
}

function compareAscii(a: string, b: string) {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function fingerprint(declarations: Record<string, unknown>) {
  return hash(JSON.stringify(declarations), { algorithm: "SHA-256", returnAs: "base64url" });
}
