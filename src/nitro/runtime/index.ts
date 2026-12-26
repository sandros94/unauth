import type { Disclosure, ManagedServer, PublicSession } from "../config.ts";
import type { SessionActions } from "./session.ts";

export { authorization, type Authorization, type CheckedPermission } from "./authorization.ts";
export { providerRoute } from "./sign-in.ts";
export { externalSessions } from "./external.ts";
export { opaqueSessions } from "./managed.ts";
export { sealedSessions } from "./sealed.ts";
export { deriveJWK } from "../../n/derive-jwk.ts";
export type { AuthSession, SessionContents, SessionEdit } from "./session.ts";

/** Bind the application's disclosure function without handing it the private session object. */
export function managedServer<E, U, D, V>(
  actions: SessionActions<E, U, D>,
  config: Disclosure<U, D, V>,
): ManagedServer<E, U, D, V> {
  async function sessionPublic(event: E): Promise<PublicSession<V>> {
    const current = await actions.sessionRead(event);
    if (!current) return { signedIn: false };
    if (!config.public) return { signedIn: true };
    const { user, data } = current;
    return { signedIn: true, user: await config.public({ user, data }) };
  }
  return {
    ...actions,
    sessionPublic,
    session: {
      read: actions.sessionRead,
      require: actions.sessionRequire,
      create: actions.sessionCreate,
      clear: actions.sessionClear,
      rotateToken: actions.sessionRotateToken,
      update: actions.sessionUpdate,
      replace: actions.sessionReplace,
      public: sessionPublic,
    },
  };
}
