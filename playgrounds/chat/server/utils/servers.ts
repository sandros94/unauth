import type { Grants, PlaceKey, PreparedPlace, Rule } from "unauth/z";

import { authz } from "#unauth/server";

export type Permission = (typeof CHAT)[number] | (typeof MODERATION)[number];

export interface Room {
  id: string;
  category?: string;
  parent?: string;
  target: PreparedPlace;
}

interface Message {
  id: string;
  author: string;
  text: string;
  reactions: Map<string, Set<string>>;
}

interface Group {
  preset?: "member" | "moderator" | "admin";
  permissions: Permission[];
  editable: boolean;
}

export interface Guild {
  id: string;
  target: PreparedPlace;
  rooms: Map<string, Room>;
  categories: Map<string, PreparedPlace>;
  groups: Map<string, Group>;
  members: Map<string, { roles: Set<string>; until?: number }>;
  overwrites: Map<PlaceKey, Map<string, Rule[]>>;
  snapshots: Map<string, Map<PlaceKey, Grants>>;
}

// These indexes share one process. No await between a membership check and a change.
export const guilds = new Map<string, Guild>();
export const memberships = new Map<string, Set<string>>();
export const conversations = new Map<PlaceKey, Message[]>();

const acme = createGuild("acme", PEOPLE, [
  { id: "welcome", category: "lobby" },
  { id: "chat", category: "lobby" },
  { id: "faq", parent: "chat" },
  { id: "staff-room", category: "staff" },
  { id: "old-news", category: "archive" },
  { id: "hall-of-fame", category: "archive" },
  { id: "random" },
]);
createGuild("globex", ["alice", "gina"], [{ id: "lounge" }]);
createGuild("initech", ["bob"], [{ id: "cubicles" }]);

acme.groups.set("admins", { preset: "admin", editable: false, permissions: [] });
acme.groups.set("mods", { preset: "moderator", editable: false, permissions: [] });
acme.groups.set("helpers", { editable: true, permissions: ["member:timeout"] });
acme.groups.set("quarantine", { editable: false, permissions: [] });
acme.members.get("alice")!.roles.add("admins");
acme.members.get("dave")!.roles.add("mods");
acme.members.get("dave")!.roles.add("quarantine");
acme.members.get("frank")!.roles.add("mods");

const everyone = groupSubject(acme, "everyone");
const quarantine = groupSubject(acme, "quarantine");
setOverwrite(acme, acme.rooms.get("welcome")!.target, everyone, "message:send", "exclude");
// Implications are not prerequisites. Restoring read in the archive shouldn't restore posts.
for (const category of ["staff", "archive"]) {
  for (const permission of CHAT)
    setOverwrite(acme, acme.categories.get(category)!, everyone, permission, "exclude");
}
setOverwrite(acme, acme.rooms.get("hall-of-fame")!.target, everyone, "message:read", "assign");
setOverwrite(acme, acme.target, quarantine, "message:send", "deny");
setOverwrite(acme, acme.target, quarantine, "thread:send", "deny");

export function groupSubject(guild: Guild, role: string) {
  return `role:${guild.id}:${role}`;
}

export function setOverwrite(
  guild: Guild,
  target: PreparedPlace,
  subject: string,
  value: Permission,
  kind?: Rule["kind"],
) {
  const bySubject = guild.overwrites.get(target.key) ?? new Map<string, Rule[]>();
  const rules = (bySubject.get(subject) ?? []).filter((rule) => rule.value !== value);
  if (kind) rules.push({ kind, subject, value, place: target.key });
  if (rules.length) bySubject.set(subject, rules);
  else bySubject.delete(subject);
  guild.overwrites.set(target.key, bySubject);
}

function createGuild(id: string, users: readonly string[], rooms: Omit<Room, "target">[]): Guild {
  const guild: Guild = {
    id,
    target: authz.place({ server: id }),
    rooms: new Map(),
    categories: new Map(),
    members: new Map(),
    groups: new Map(),
    snapshots: new Map(),
    overwrites: new Map(),
  };
  guilds.set(id, guild);
  guild.groups.set("everyone", { preset: "member", permissions: [], editable: false });

  for (const user of users) {
    const servers = memberships.get(user) ?? new Set<string>();
    memberships.set(user, servers.add(id));
    guild.members.set(user, { roles: new Set() });
  }

  for (const room of rooms) {
    const { parent } = room;
    const channel = parent ? guild.rooms.get(parent) : undefined;
    if (parent && (!channel || channel.parent)) throw new Error(`Unknown channel ${parent}.`);
    const category = channel ? channel.category : room.category;
    if (category && !channel)
      guild.categories.set(category, authz.place({ server: id }, { category }));

    let target: PreparedPlace;
    if (channel) {
      target = category
        ? authz.place({ server: id }, { category }, { channel: channel.id }, { thread: room.id })
        : authz.place({ server: id }, { channel: channel.id }, { thread: room.id });
    } else {
      target = category
        ? authz.place({ server: id }, { category }, { channel: room.id })
        : authz.place({ server: id }, { channel: room.id });
    }
    guild.rooms.set(room.id, { ...room, category, target });
    conversations.set(target.key, []);
  }

  return guild;
}
