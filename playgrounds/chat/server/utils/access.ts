import { createError, getQuery, type RequestEvent } from "nuxt/server";
import type { Grants, PlaceKey, PreparedPlace, Rule } from "unauth/z";

import { authz } from "#unauth/server";

import type { Guild, Permission, Room } from "./servers";

export interface Actor {
  guild: Guild;
  subject: string;
}

export function requireGuild(event: RequestEvent, subject: string): Actor {
  const { server } = getQuery(event);
  const guild = typeof server === "string" && guilds.get(server);
  if (!guild || !guild.members.has(subject)) throw unavailable();

  return { guild, subject };
}

export function requireRoom(event: RequestEvent, guild: Guild) {
  const { room } = getQuery(event);
  const selected = typeof room === "string" && guild.rooms.get(room);
  if (!selected) throw unavailable();

  return selected;
}

// One fixed question set per target. Never accept a cache key or grant from the client.
export function getAccess(actor: Actor, room?: Room) {
  const { guild, subject } = actor;
  const target = room?.target ?? guild.target;
  const snapshots = guild.snapshots.get(subject) ?? new Map<PlaceKey, Grants>();
  let grants = snapshots.get(target.key);

  if (!grants) {
    const permissions = room
      ? ([...READ_ROOM, "reaction:add", sendPermission(room.parent)] as const)
      : MODERATION;
    grants = authz.issue(getEvidence(actor, target, permissions), [
      { permissions, target: target.key },
    ]);
    snapshots.set(target.key, grants);
    guild.snapshots.set(subject, snapshots);
  }

  return { subject, grants };
}

export function canReadRoom(actor: Actor, room: Room) {
  // A thread exposes its parent name, even if a narrower assignment restored its own view.
  const chain = room.parent ? [actor.guild.rooms.get(room.parent)!, room] : [room];

  return chain.every((entry) =>
    authz
      .with(getAccess(actor, entry))
      .can(READ_ROOM, entry.target)
      .every((allowed) => allowed === true),
  );
}

export function assertCurrent(
  actor: Actor,
  target: PreparedPlace,
  permissions: readonly [Permission, ...Permission[]],
) {
  const current = authz.with(getEvidence(actor, target, permissions));
  const answers = current.can(permissions, target);
  if (answers.every(Boolean)) return;
  if (
    permissions.some(
      (permission, index) =>
        (permission === "channel:view" || permission === "message:read") && !answers[index],
    )
  )
    throw unavailable();
  throw createError({ status: 403, message: "Access changed. Refresh the page." });
}

function getEvidence(
  { guild, subject }: Actor,
  target: PreparedPlace,
  permissions: readonly Permission[],
) {
  const member = guild.members.get(subject);
  if (!member) throw unavailable();
  const { values } = authz.related(permissions);
  const rules: Rule[] = [];
  const sources = [subject];
  const place = guild.target.key;

  for (const role of ["everyone", ...member.roles]) {
    const group = guild.groups.get(role)!;
    const source = groupSubject(guild, role);
    sources.push(source);
    // Editable groups contribute concrete assignments, never runtime catalog entries.
    for (const value of group.preset ? [group.preset] : group.permissions) {
      if (values.includes(value)) rules.push({ kind: "assign", subject: source, value, place });
    }
  }

  for (const key of target.chain) {
    const bySubject = guild.overwrites.get(key);
    if (!bySubject) continue;
    for (const source of sources) {
      for (const rule of bySubject.get(source) ?? []) {
        if (values.includes(rule.value)) rules.push(rule);
      }
    }
  }

  const expiresAt = member.until;
  if (expiresAt !== undefined && expiresAt > Date.now() / 1000) {
    for (const value of ["message:send", "thread:send", "reaction:add"]) {
      if (values.includes(value)) rules.push({ kind: "deny", subject, value, place, expiresAt });
    }
  }

  return { subject, rules };
}
