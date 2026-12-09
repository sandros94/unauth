import { useKV } from "nitro/kv";
import { type RequestEvent, createError } from "nuxt/server";
import type { Statement, StoredRole } from "unauth/z";
import type { Message } from "#shared/types/chat";

export interface PlaceDoc {
  id: string;
  name: string;
  place: string;
}

export interface ChannelEntry extends PlaceDoc {
  category?: string;
  threads: PlaceDoc[];
}

export interface ServerDoc {
  id: string;
  name: string;
  place: string;
  categories: PlaceDoc[];
  channels: ChannelEntry[];
  roles: { id: string; name: string }[];
  members: Record<string, { name: string; roles: string[] }>;
  storedRoles: StoredRole[];
  statements: Statement[];
}

export interface MemberDoc {
  id: string;
  name: string;
  passwordHash: string;
  servers: string[];
}

export interface ChannelDoc {
  server: string;
  id: string;
  place: string;
  messages: Message[];
  threads: Record<string, { place: string; messages: Message[] }>;
}

export function idParam(event: RequestEvent, name: string): string {
  const value = event.context.params?.[name];
  if (!isId(value)) throw notFound();
  return value;
}

export function notFound(): Error {
  return createError({ status: 404, statusText: "Not Found" });
}

export function badRequest(message: string): Error {
  return createError({ status: 400, statusText: "Bad Request", message });
}

export async function readServer(event: RequestEvent, id: string): Promise<ServerDoc | null> {
  return read(serverReads, event, `servers:${id}`);
}

export async function requireServer(event: RequestEvent, id: string): Promise<ServerDoc> {
  const doc = await readServer(event, id);
  if (doc === null) throw notFound();
  return doc;
}

export async function readServers(
  event: RequestEvent,
  ids: readonly string[],
): Promise<ServerDoc[]> {
  const docs = await Promise.all(ids.map((id) => readServer(event, id)));
  return docs.filter((doc) => doc !== null);
}

export async function readMember(event: RequestEvent, id: string): Promise<MemberDoc | null> {
  return isId(id) ? read(memberReads, event, `members:${id}`) : null;
}

export async function readChannel(
  event: RequestEvent,
  server: string,
  channel: string,
): Promise<ChannelDoc> {
  const doc = await read(channelReads, event, `channels:${server}:${channel}`);
  if (doc === null || doc.server !== server) throw notFound();
  return doc;
}

export async function writeServer(event: RequestEvent, doc: ServerDoc): Promise<void> {
  await write(serverReads, event, `servers:${doc.id}`, doc);
}

export async function writeMember(event: RequestEvent, doc: MemberDoc): Promise<void> {
  await write(memberReads, event, `members:${doc.id}`, doc);
}

export async function writeChannel(event: RequestEvent, doc: ChannelDoc): Promise<void> {
  await write(channelReads, event, `channels:${doc.server}:${doc.id}`, doc);
}

let seeded: Promise<void> | undefined;

const ID = /^[a-z][a-z0-9-]{0,14}$/;

type Reads<T> = WeakMap<RequestEvent, Map<string, Promise<T | null>>>;

const serverReads: Reads<ServerDoc> = new WeakMap();
const memberReads: Reads<MemberDoc> = new WeakMap();
const channelReads: Reads<ChannelDoc> = new WeakMap();

function read<T>(reads: Reads<T>, event: RequestEvent, key: string): Promise<T | null> {
  let held = reads.get(event);
  if (held === undefined) {
    held = new Map();
    reads.set(event, held);
  }
  let value = held.get(key);
  if (value === undefined) {
    value = ensureSeed().then(() => useKV("chat").getItem<T>(key));
    held.set(key, value);
  }
  return value;
}

async function write<T extends object>(
  reads: Reads<T>,
  event: RequestEvent,
  key: string,
  value: T,
): Promise<void> {
  await ensureSeed();
  await useKV("chat").setItem(key, value);
  reads.get(event)?.set(key, Promise.resolve(structuredClone(value)));
}

function ensureSeed(): Promise<void> {
  if (seeded === undefined) {
    seeded = seedChat();
    seeded.catch(() => (seeded = undefined));
  }
  return seeded;
}

function isId(value: unknown): value is string {
  return typeof value === "string" && ID.test(value);
}
