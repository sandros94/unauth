import { type UnauthErrorCauseMap, UnauthError } from "../../error.ts";

type Code = Extract<keyof UnauthErrorCauseMap, `ERR_AUTHZ_${string}`>;

export function refuse<C extends Code>(
  code: C,
  cause: UnauthErrorCauseMap[C],
  message: string,
): never {
  throw new UnauthError(message, code, { status: 400, cause });
}

export function malformed(field: UnauthErrorCauseMap["ERR_AUTHZ_MALFORMED"]["field"]): never {
  refuse("ERR_AUTHZ_MALFORMED", { field }, `Malformed ${field}.`);
}

export function unknownPermission(value: string): never {
  refuse("ERR_AUTHZ_PERMISSION_UNKNOWN", { value }, `No declared permission matches ${value}.`);
}
