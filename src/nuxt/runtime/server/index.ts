export {
  type AuthzConfig,
  type ExternalSessionConfig,
  type GrantsConfig,
  type OpaqueSessionConfig,
  type SignInConfig,
  type StatementsRead,
  type StatementsScope,
  type UnauthConfig,
  type UnauthFunctions,
  defineUnauthConfig,
} from "./utils/config.ts";
export { type AuthorizeOptions, answers, authorize, could, refreshGrants } from "./utils/authz.ts";
export { withUnauthErrors } from "./utils/errors.ts";
export {
  clearUserSession,
  getUser,
  requireUser,
  rotateUserSession,
  setUserSession,
} from "./utils/user.ts";
export { useUnauthSession } from "#unauth/session";
export { type SignInHooks, type SignInMemo, signInHooks } from "./utils/sign-in.ts";
export type { UnauthErrorData } from "./_internal/errors.ts";
export type {
  AnswersResponse,
  Permission,
  Preset,
  UnauthContext,
  UnauthSession,
  UnauthSessionData,
  UnauthState,
  User,
} from "#unauth/types";
