import { configError } from "../../_internal/shared.ts";
import { UnauthError, type UnauthErrorCauseMap } from "../../error.ts";
import { assertFormStart } from "../../n/flow/_internal/form-start.ts";
import type { ProvenIdentity, Provider } from "../../n/flow/types.ts";
import type { WebRequestEvent } from "../../n/request-event.ts";
import { defineSignInHandler, type SignInHandlerOptions } from "../../n/sign-in.ts";
import { requireSignedIn } from "./managed.ts";
import type { SessionContents } from "./session.ts";

type Awaitable<T> = T | Promise<T>;
type Operation = "link" | "reauthenticate";
interface Intent {
  operation: Operation;
  id: string;
}
interface Current<U> {
  user: U;
  id?: string;
}

interface AccountFlow<E, U, D, P> {
  sessions: {
    sessionCreate(event: E, contents: SessionContents<U, D>): Promise<unknown>;
    sessionRead?(event: E): Promise<Current<U> | undefined>;
    sessionReplace?(
      event: E,
      expected: { id: string },
      contents: SessionContents<U, D>,
    ): Promise<unknown>;
  };
  account(context: { identity: ProvenIdentity<P>; event: E }): Awaitable<SessionContents<U, D>>;
  link?(context: { user: U; identity: ProvenIdentity<P>; event: E }): Awaitable<void | boolean>;
  reauthenticate?(context: { user: U; identity: ProvenIdentity<P>; event: E }): Awaitable<boolean>;
  onSuccess?: never;
}

type RouteOptions<E extends WebRequestEvent, U, D, P> = Pick<
  SignInHandlerOptions<P, void, E, Intent>,
  "key" | "fetch" | "redirect"
> & {
  name: string;
  origin: string;
} & (
    | AccountFlow<E, U, D, P>
    | { onSuccess(context: { identity: ProvenIdentity<P>; event: E }): Awaitable<Response | void> }
  );

/** A normal sign-in never infers linking from session presence. Only the sealed start selects a bound operation. */
export function providerRoute<E extends WebRequestEvent, U, D, P>(
  provider: Provider<P>,
  options: RouteOptions<E, U, D, P>,
): (event: E) => Promise<Response> {
  const { name, origin, key, fetch, redirect } = options;
  const prefix = "[unauth/nitro]";
  if (provider.id !== name)
    throw configError(`Provider "${name}" must have the same id as its configuration key.`, {
      prefix,
    });
  const flow = "sessions" in options ? options : undefined;
  if (
    flow &&
    (((flow.link || flow.reauthenticate) && !flow.sessions.sessionRead) ||
      (flow.reauthenticate && !flow.sessions.sessionReplace))
  ) {
    throw configError(
      "Linking requires session reads. Reauthentication also requires replacement.",
      { prefix },
    );
  }
  async function current(event: E) {
    const session = requireSignedIn(await flow?.sessions.sessionRead?.(event));
    const { id, user } = session;
    if (typeof id !== "string" || !id)
      throw configError("A session-bound operation requires an authenticated instance id.", {
        prefix,
      });
    return { id, user };
  }
  return defineSignInHandler<P, Response | void, E, Intent>(provider, {
    origin,
    key,
    fetch,
    redirect,
    async onStart(event) {
      const intents = new URL(event.req.url).searchParams.getAll("intent");
      if (!intents.length) return undefined;
      if (intents.length !== 1) throw invalid("ambiguous");
      const [operation] = intents;
      if (operation !== "link" && operation !== "reauthenticate") throw invalid("unknown");
      if (!flow?.[operation]) throw invalid("unavailable");
      assertFormStart(event.req, [origin]);
      const { id } = await current(event);
      return { memo: { operation, id } };
    },
    async onSuccess(event, { identity, memo }) {
      if (!memo) {
        if (options.onSuccess) return options.onSuccess({ identity, event });
        const contents = await options.account({ identity, event });
        await options.sessions.sessionCreate(event, contents);
        return undefined;
      }
      const { operation } = memo;
      if (!flow || (operation !== "link" && operation !== "reauthenticate") || !flow[operation])
        throw invalid("unavailable");
      const { id, user } = await current(event);
      if (memo.id !== id) throw refused(operation, "changed");
      const proof = { user: structuredClone(user), identity, event };
      if (operation === "link") {
        if ((await flow.link?.(proof)) === false) throw refused(operation, "refused");
      } else {
        if ((await flow.reauthenticate?.(proof)) !== true) throw refused(operation, "refused");
        if (!flow.sessions.sessionReplace) throw invalid("unavailable");
        await flow.sessions.sessionReplace(event, { id }, { user });
      }
      return undefined;
    },
    onError(_event, error) {
      return new Response("Sign-in could not be completed.", {
        status: error.status ?? 500,
        headers: { "cache-control": "no-store" },
      });
    },
  });
}

function invalid(reason: UnauthErrorCauseMap["ERR_AUTHN_INTENT_INVALID"]["reason"]) {
  return new UnauthError(
    "[unauth/nitro] Start one supported sign-in operation.",
    "ERR_AUTHN_INTENT_INVALID",
    { status: 400, cause: { reason } },
  );
}

function refused(operation: Operation, reason: "changed" | "refused") {
  return new UnauthError(
    "[unauth/nitro] The account operation was not authorized. Start again.",
    "ERR_AUTHN_INTENT_REFUSED",
    { status: reason === "changed" ? 409 : 403, cause: { operation, reason } },
  );
}
