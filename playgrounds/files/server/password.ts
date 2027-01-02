import { Buffer } from "node:buffer";
import { timingSafeEqual } from "node:crypto";
import { argon2id } from "@noble/hashes/argon2.js";
import { deserialize, serialize } from "@phc/format";

// Workers can't load a native addon. Keep the memory budget per verification explicit.
const params = { m: 19_456, t: 2, p: 1 };

export function hashPassword(password: string): string {
  const salt = Buffer.from(crypto.getRandomValues(new Uint8Array(16)));
  const hash = Buffer.from(argon2id(password, salt, { ...params, dkLen: 32 }));

  // serialize converts numeric costs to strings in place.
  return serialize({ id: "argon2id", version: 19, params: { ...params }, salt, hash });
}

export function verifyPassword(password: string, encoded: string): boolean {
  const { id, version, params: cost, salt, hash } = deserialize(encoded);
  const m = Number(cost?.m);
  const t = Number(cost?.t);
  const p = Number(cost?.p);

  if (
    id !== "argon2id" ||
    version !== 19 ||
    salt?.length !== 16 ||
    hash?.length !== 32 ||
    !cost ||
    Object.keys(cost).length !== 3 ||
    !Number.isSafeInteger(m) ||
    m < params.m ||
    m > 65_536 ||
    !Number.isSafeInteger(t) ||
    t < params.t ||
    t > 4 ||
    !Number.isSafeInteger(p) ||
    p < 1 ||
    p > 4
  ) {
    throw new Error("Use an Argon2id hash within the Files example's supported costs.");
  }

  return timingSafeEqual(hash, argon2id(password, salt, { m, t, p, dkLen: hash.length }));
}
