import type { PGlite } from "@electric-sql/pglite";
import { createError } from "nuxt/server";

let memory: Promise<PGlite> | undefined;
const cache = new Map<string, string>();
const storage = process.env.FILES_STORAGE ?? "memory";
if (storage !== "memory" && storage !== "neon")
  throw new Error("Choose memory or neon for FILES_STORAGE.");

// One text column keeps the Postgres wire representation identical on both adapters.
export async function query<T>(sql: string, params: (string | null)[]): Promise<T> {
  const rows = await execute(sql, params);
  if (rows.length !== 1 || typeof rows[0]?.result !== "string")
    throw new Error("Expected one JSON result.");
  return JSON.parse(rows[0].result);
}

export async function execute(sql: string, params: (string | null)[]) {
  if (storage === "memory") {
    // Keep PGlite and the local demo accounts out of the Worker bundle.
    if (import.meta.preset === "cloudflare-module")
      throw new Error("Set FILES_STORAGE=neon on Workers.");
    memory ??= import("../db/local").then(({ createLocalDatabase }) => createLocalDatabase());
    return (await (await memory).query<{ result: string }>(sql, params)).rows;
  }

  const connection = required("FILES_DATABASE_URL");
  const { hostname } = new URL(connection);
  if (!hostname.endsWith(".neon.tech")) throw new Error("Use a direct Neon Postgres URL.");
  const response = await fetch(`https://${hostname}/sql`, {
    method: "POST",
    redirect: "manual",
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
      "Neon-Connection-String": connection,
      "Neon-Raw-Text-Output": "true",
      "Neon-Array-Mode": "true",
    },
    body: JSON.stringify({ query: sql, params }),
  });
  if (!response.ok) throw createError({ status: 503, message: "Postgres is unavailable." });
  const result: { rows: [string][] } = await response.json();
  return result.rows.map(([resultText]) => ({ result: resultText }));
}

// Never reuse a generation after its 5 s window, even if a distant replica still has it.
export async function snapshot<T, R>(
  key: string,
  read: () => Promise<T>,
  evaluate: (entry: T) => R | undefined,
) {
  const generation = Math.floor(Date.now() / 5000);
  const address = `files-v1:${generation}:${key}`;
  let stored: string | undefined;
  if (storage === "memory") {
    stored = cache.get(address);
  } else {
    const response = await kv(address);
    if (response.ok) stored = await response.text();
    else if (
      response.status !== 404 ||
      !(await response.json()).errors?.some((e: { code: number }) => e.code === 10009)
    )
      throw unavailable();
  }
  if (stored !== undefined) {
    const entry = JSON.parse(stored);
    if (entry.address !== address) throw new Error("Wrong snapshot binding.");
    const result = evaluate(entry.value);
    if (result !== undefined) return { source: "kv", ...result };
  }
  const value = await read();
  const result = evaluate(value);
  if (result === undefined) throw new Error("Postgres selection did not cover the page.");
  const encoded = JSON.stringify({ address, value });
  if (storage === "memory") {
    if (cache.size >= 256) cache.delete(cache.keys().next().value!);
    cache.set(address, encoded);
  } else if (stored === undefined) {
    const response = await kv(address, encoded);
    if (!response.ok) throw unavailable();
  }
  return { source: "postgres", ...result };
}

function kv(address: string, body?: string) {
  const account = required("FILES_KV_ACCOUNT");
  const namespace = required("FILES_KV_NAMESPACE");
  const path = `https://api.cloudflare.com/client/v4/accounts/${account}/storage/kv/namespaces/${namespace}/values/${encodeURIComponent(address)}`;
  return fetch(body === undefined ? path : `${path}?expiration_ttl=60`, {
    headers: { Authorization: `Bearer ${required("FILES_KV_TOKEN")}` },
    method: body === undefined ? "GET" : "PUT",
    redirect: "manual",
    cache: "no-store",
    body,
  });
}

function required(name: string) {
  const value = process.env[name];
  if (!value) throw new Error(`Set ${name} for the deployment adapter.`);
  return value;
}

function unavailable() {
  return createError({ status: 503, message: "Workers KV is unavailable." });
}
