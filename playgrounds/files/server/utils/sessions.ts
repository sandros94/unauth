import { type OpaqueSessionStore, kvSessionStore } from "unauth/session";
import type { CacheDriver } from "unauth/utils";
import type { UnauthSessionData } from "#unauth/server";

export function filesSessionStore(): OpaqueSessionStore<UnauthSessionData> {
  return (store ??= kvSessionStore<UnauthSessionData>(driver));
}

const driver: CacheDriver = {
  get: <T>(key: string) => useStorage("sessions").getItem<T>(key),
  set: async (key, value, options) => {
    if (value === null) await useStorage("sessions").removeItem(key);
    else if (typeof value === "object") await useStorage("sessions").setItem(key, value, options);
    else throw new TypeError(`The sessions storage keeps objects, not a ${typeof value}.`);
  },
};

let store: OpaqueSessionStore<UnauthSessionData> | undefined;
