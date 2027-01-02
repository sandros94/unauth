import { defineJWESession, type ExpiresIn, type SessionManager } from "unjwt/session";
import { definedSession } from "../../_internal/session-error.ts";
import { configError, durationSeconds, isRecord } from "../../_internal/shared.ts";
import type { WebRequestEvent } from "../../n/request-event.ts";
import { conflictError, noSessionError } from "../../session/_internal/errors.ts";
import { requireSignedIn, sessionContents, sessionEdit } from "./managed.ts";
import type {
  AuthSession,
  SealedOptions,
  SessionActions,
  SessionContents,
  SessionKey,
} from "./session.ts";

const prefix = "[unauth/session]";

interface Claims<U, D> {
  sid: string;
  siat: number;
  sexp: number;
  contents: SessionContents<U, D>;
}

interface Change<U, D> {
  previous?: AuthSession<U, D>;
  renew?: boolean;
  replace?: boolean;
}

/** A sealed credential is a snapshot. Clearing this cookie cannot revoke another copy. */
export function sealedSessions<E extends WebRequestEvent, U, D>(
  config: SealedOptions<E, U, D>,
  key: SessionKey<E>,
): SessionActions<E, U, D> {
  const lifetime = duration(config.maxAge, "maxAge");
  const tokenAge = config.token ? duration(config.token.maxAge, "token.maxAge") : lifetime;
  const roll = config.token?.rolling;
  const threshold =
    roll === true
      ? 0
      : roll === undefined || roll === false
        ? undefined
        : duration(roll, "token.rolling");
  if (
    config.store !== undefined ||
    tokenAge > lifetime ||
    (threshold !== undefined && (threshold >= tokenAge || tokenAge === lifetime))
  ) {
    throw configError(
      "Use a token lifetime within the session lifetime and a shorter rolling threshold.",
      { prefix },
    );
  }

  type Binding = Awaited<ReturnType<typeof bind>>;
  const bindings = new WeakMap<E, Promise<Binding>>();
  function run<T>(event: E, operation: (binding: Binding) => Promise<T>): Promise<T> {
    let pending = bindings.get(event);
    if (!pending) {
      pending = bind(event);
      bindings.set(event, pending);
    }
    return pending.then((binding) => binding.run(() => operation(binding)));
  }

  async function bind(event: E) {
    let expected: (Change<U, D> & { until: number }) | undefined;
    const secret = await key(event);
    const definition = definedSession(
      () =>
        defineJWESession<Claims<U, D>, number, E>({
          key: secret,
          name: config.name ?? "__Host-unauth",
          cookie: config.cookie,
          maxAge: tokenAge,
          jwe: { encryptOptions: { protectedHeader: { typ: "unauth-session+jwt" } } },
          hooks: {
            async onUpdate({ session }) {
              const next = readClaims(session);
              // unjwt takes a relative age. Verify the actual issued deadline before delivery.
              if (!expected || !next || next.credential.expiresAt !== expected.until)
                throw noSessionError(prefix, "update");
              const { previous, replace } = expected;
              if (previous) {
                checkLive(previous);
                if (replace && config.beforeReplace) {
                  await config.beforeReplace({ previous: structuredClone(previous), next, event });
                  checkLive(previous);
                }
              }
              if (Date.now() >= expected.until) throw noSessionError(prefix, "update");
            },
          },
        }),
      { prefix },
    );
    const manager = await definition.use(event);
    let checked = false;
    let tail = Promise.resolve();

    async function write(contents: SessionContents<U, D>, change: Change<U, D>) {
      const keep = change.replace ? undefined : change.previous;
      const now = Math.floor(Date.now() / 1000);
      const sexp = keep ? keep.expiresAt / 1000 : now + lifetime;
      const until =
        keep && !change.renew ? keep.credential.expiresAt / 1000 : Math.min(now + tokenAge, sexp);
      if (until <= now) throw noSessionError(prefix, "update");
      const claims = {
        sid: keep?.id ?? crypto.randomUUID(),
        siat: keep ? keep.createdAt / 1000 : now,
        sexp,
        contents: sessionContents(contents),
      };
      expected = { ...change, until: until * 1000 };
      try {
        await manager.update(claims, { maxAge: until - now });
        checked = true;
        return requireSignedIn(readClaims(manager));
      } finally {
        expected = undefined;
      }
    }

    return {
      run<T>(operation: () => Promise<T>) {
        const result = tail.then(operation);
        tail = result.then(
          () => {},
          () => {},
        );
        return result;
      },
      current: () => requireSignedIn(readClaims(manager)),
      write,
      async clear() {
        await manager.clear();
      },
      async read() {
        const previous = readClaims(manager);
        if (!previous || checked) return previous;
        checked = true;
        const { issuedAt, expiresAt } = previous.credential;
        if (
          threshold === undefined ||
          manager.source !== "cookie" ||
          Date.now() - issuedAt < threshold * 1000 ||
          expiresAt >= previous.expiresAt
        )
          return previous;
        return write(previous, { previous, renew: true });
      },
    };
  }

  const sessionRead = (event: E) => run(event, (binding) => binding.read());
  return {
    sessionRead,
    async sessionRequire(event) {
      return requireSignedIn(await sessionRead(event));
    },
    sessionCreate: (event, contents) => run(event, (binding) => binding.write(contents, {})),
    sessionUpdate: (event, edit, options) =>
      run(event, (binding) => {
        const previous = binding.current();
        return binding.write(
          { ...previous, ...sessionEdit(edit) },
          { previous, renew: options?.renew },
        );
      }),
    sessionRotateToken: (event, options) =>
      run(event, (binding) => {
        const previous = binding.current();
        return binding.write(previous, { previous, renew: options?.renew });
      }),
    sessionReplace: (event, caller, contents) =>
      run(event, (binding) => {
        const previous = binding.current();
        if (caller.id !== previous.id) throw conflictError(prefix, "replace");
        return binding.write(contents, { previous, replace: true });
      }),
    sessionClear: (event) => run(event, (binding) => binding.clear()),
  };
}

function duration(value: ExpiresIn, label: string) {
  return durationSeconds(value, { prefix, label });
}

function checkLive(session: AuthSession<unknown, unknown>) {
  if (Date.now() >= session.credential.expiresAt) throw noSessionError(prefix, "update");
}

function readClaims<U, D>(
  token: Pick<SessionManager<Claims<U, D>, number>, "id" | "createdAt" | "expiresAt" | "data">,
): AuthSession<U, D> | undefined {
  const { sid, siat, sexp, contents } = token.data;
  const { createdAt, expiresAt } = token;
  if (
    !token.id ||
    typeof sid !== "string" ||
    !sid ||
    !Number.isSafeInteger(siat) ||
    !Number.isSafeInteger(sexp) ||
    siat * 1000 > createdAt ||
    expiresAt > sexp * 1000 ||
    expiresAt <= Date.now() ||
    !isRecord(contents) ||
    contents.user === undefined ||
    contents.user === null
  )
    return undefined;
  return {
    ...sessionContents(contents),
    id: sid,
    createdAt: siat * 1000,
    expiresAt: sexp * 1000,
    credential: { issuedAt: createdAt, expiresAt },
  };
}
