import { authz, config, presets, session } from "#unauth/config";
import type { UnauthFunctions } from "../utils/config.ts";
import { configError } from "./errors.ts";
import { isRecord } from "./record.ts";

const FUNCTIONS: readonly {
  name: keyof UnauthFunctions;
  key: string;
  /** Why the settings read it, where they require it. */
  needed: string;
  /** Why the settings never read it, where they refuse it. */
  unread: string;
}[] = [
  {
    name: "account",
    key: "signIn.account",
    needed: "`signIn.providers` mount a sign-in that ends there",
    unread: '`session.kind: "external"` signs in by itself',
  },
  {
    name: "link",
    key: "signIn.link",
    needed: "",
    unread: '`session.kind: "external"` signs in by itself',
  },
  {
    name: "store",
    key: "session.store",
    needed: '`session.kind: "opaque"` keeps its sessions in it',
    unread: 'only `session.kind: "opaque"` keeps a store',
  },
  {
    name: "user",
    key: "session.user",
    needed: '`session.kind: "external"` asks it who is asking',
    unread: "the module's session knows who is asking",
  },
  {
    name: "statements",
    key: "authz.statements",
    needed: "`authz` answers from it",
    unread: "`unauth.authz` is not set in nuxt.config.ts",
  },
  {
    name: "bases",
    key: "authz.grants.bases",
    needed: "",
    unread: "grants are off, or `authz.grants.bases` is a list in nuxt.config.ts",
  },
];
const KEYS: readonly string[] = FUNCTIONS.map(({ key }) => key);

/** What {@link getFunctions} read, once it has. */
let loaded: UnauthFunctions | undefined;

/**
 * The application's functions, from the default export of `server/unauth.config.ts`, read at the
 * first call: the file imports server utils that import this module back, so it is not loaded
 * yet while this module is. Refused when the file holds anything but the functions it takes, at
 * their keys.
 */
export function getFunctions(): UnauthFunctions {
  loaded ??= readFunctions(config);

  return loaded;
}

/**
 * Refuses functions that do not match the settings of `unauth` in `nuxt.config.ts`: one they read
 * and the file does not give, or one the file gives and they never read. The module's server
 * plugin runs it as the server starts.
 */
export function assertFunctions(): void {
  const grants = authz === false ? false : authz.grants;
  const expected: Record<keyof UnauthFunctions, boolean | "either"> = {
    account: presets || (session !== false && "either"),
    link: session !== false && "either",
    store: session !== false && session.kind === "opaque",
    user: session === false,
    statements: authz !== false,
    bases: grants !== false && grants.bases === undefined && "either",
  };

  for (const { name, key, needed, unread } of FUNCTIONS) {
    const given = getFunctions()[name] !== undefined;
    if (expected[name] === true && !given) {
      throw configError(`server/unauth.config.ts needs \`${key}\`: ${needed}.`);
    }
    if (expected[name] === false && given) {
      throw configError(`\`${key}\` in server/unauth.config.ts is never read: ${unread}.`);
    }
  }
}

/**
 * The function `name` of the application, where the settings made sure it has one:
 * {@link assertFunctions} refuses a file that lacks a function they read.
 */
export function required<TName extends keyof UnauthFunctions>(
  name: TName,
): NonNullable<UnauthFunctions[TName]> {
  const fn = getFunctions()[name];
  if (fn === undefined) {
    const key = FUNCTIONS.find((known) => known.name === name)?.key ?? name;
    throw configError(`server/unauth.config.ts gives no \`${key}\` function.`);
  }
  return fn;
}

function readFunctions(file: unknown): UnauthFunctions {
  if (!isRecord(file)) {
    throw configError(
      "server/unauth.config.ts must `export default defineUnauthConfig({ ... })` with an object.",
    );
  }

  const read: UnauthFunctions = {};
  for (const { name, key } of FUNCTIONS) {
    const [topic = "", ...path] = key.split(".");
    let member: unknown = file[topic];
    for (const part of path) member = isRecord(member) ? member[part] : undefined;
    if (member === undefined) continue;
    if (typeof member !== "function") {
      throw configError(`\`${key}\` in server/unauth.config.ts must be a function.`);
    }
    Object.defineProperty(read, name, { value: member, enumerable: true });
  }
  assertKnownKeys(file, "");

  return read;
}

/** Refuses a key of the file that holds no function: settings go in `nuxt.config.ts`. */
function assertKnownKeys(value: Record<string, unknown>, at: string): void {
  for (const [key, member] of Object.entries(value)) {
    const path = at === "" ? key : `${at}.${key}`;
    if (KEYS.includes(path)) continue;
    if (isRecord(member) && KEYS.some((known) => known.startsWith(`${path}.`))) {
      assertKnownKeys(member, path);
      continue;
    }
    throw configError(
      `\`${path}\` in server/unauth.config.ts is not a function it takes: settings go under \`unauth\` in nuxt.config.ts.`,
    );
  }
}
