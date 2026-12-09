import { deriveSecret } from "nuxt/server";
import type { JWK_oct } from "unauth/session";
import { base64UrlStringify } from "unauth/utils";

/** What every key the module derives is called for. */
export type KeyPurpose = "unauth:session" | "unauth:flow";

/**
 * The `A256GCM` key for `purpose`, derived from the application's `appSecret` with
 * `deriveSecret` once per process. A failed derivation is not kept: the next call tries again.
 */
export function secretKey(purpose: KeyPurpose): Promise<JWK_oct<"A256GCM">> {
  let key = keys.get(purpose);
  if (key === undefined) {
    key = derive(purpose);
    keys.set(purpose, key);
    key.catch(() => keys.delete(purpose));
  }
  return key;
}

const keys = new Map<KeyPurpose, Promise<JWK_oct<"A256GCM">>>();

async function derive(purpose: KeyPurpose): Promise<JWK_oct<"A256GCM">> {
  const hex = await deriveSecret(purpose);
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return { kty: "oct", k: base64UrlStringify(bytes), alg: "A256GCM" };
}
