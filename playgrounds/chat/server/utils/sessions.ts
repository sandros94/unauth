import { useKV } from "nitro/kv";
import { type OpaqueSessionStore, kvSessionStore } from "unauth/session";
import type { CacheDriver } from "unauth/utils";
import type { UnauthSessionData } from "#unauth/server";

export function chatSessionStore(): OpaqueSessionStore<UnauthSessionData> {
  return (store ??= kvSessionStore<UnauthSessionData>(driver));
}

const driver: CacheDriver = {
  get: <T>(key: string) => useKV("sessions").getItem<T>(key),
  set: async (key, value, options) => {
    if (value === null) await useKV("sessions").removeItem(key);
    else if (typeof value === "object") await useKV("sessions").setItem(key, value, options);
    else throw new TypeError(`The sessions storage keeps objects, not a ${typeof value}.`);
  },
};

let store: OpaqueSessionStore<UnauthSessionData> | undefined;
