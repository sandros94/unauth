import { defineHandler } from "nuxt/server";

import { authz, sessionRequire } from "#unauth/server";

export default defineHandler(async (event) => {
  privateResponse(event);
  const body = await readCommand(event);
  const { user } = await sessionRequire(event);
  const actor = requireGuild(event, user.id);
  const { guild } = actor;
  const { action, member, role } = body;

  // Mutate the document and invalidate its snapshots in the same synchronous turn.
  if (action === "overwrite") {
    if (typeof body.target !== "string") throw invalidCommand();
    const target = guild.categories.get(body.target) ?? guild.rooms.get(body.target)?.target;
    assertCurrent(actor, target ?? guild.target, ["channel:manage"]);
    if (!target) throw invalidCommand();

    const { subject } = body;
    const value = CHAT.find((permission) => permission === body.value);
    const kind = OVERWRITES.find((entry) => entry === body.kind);
    if (
      typeof subject !== "string" ||
      (!guild.members.has(subject) &&
        ![...guild.groups.keys()].some((group) => groupSubject(guild, group) === subject))
    )
      throw invalidCommand();
    if (!value || (!kind && body.kind !== "remove")) throw invalidCommand();
    setOverwrite(guild, target, subject, value, kind);
  } else if (action === "edit") {
    assertCurrent(actor, guild.target, ["role:manage"]);
    const { permissions } = body;
    if (
      typeof role !== "string" ||
      !/^[a-z][a-z0-9-]{0,23}$/.test(role) ||
      !Array.isArray(permissions) ||
      !permissions.every(authz.isPermission)
    )
      throw invalidCommand();
    const group = guild.groups.get(role);
    if (group ? !group.editable : guild.groups.size >= 16) throw invalidCommand();
    guild.groups.set(role, { editable: true, permissions: [...new Set(permissions)] });
  } else {
    if (action !== "kick" && action !== "timeout" && action !== "add" && action !== "remove")
      throw invalidCommand();
    const permission =
      action === "kick" ? "member:kick" : action === "timeout" ? "member:timeout" : "role:manage";
    assertCurrent(actor, guild.target, [permission]);
    if (typeof member !== "string" || member === user.id) throw invalidCommand();
    const membership = guild.members.get(member);
    if (!membership || membership.roles.has("admins")) throw invalidCommand();

    if (action === "kick") {
      guild.members.delete(member);
      memberships.get(member)?.delete(guild.id);
      for (const bySubject of guild.overwrites.values()) bySubject.delete(member);
    } else if (action === "timeout") {
      const { seconds } = body;
      if (
        typeof seconds !== "number" ||
        !Number.isInteger(seconds) ||
        seconds < 0 ||
        seconds > 3600
      )
        throw invalidCommand();
      membership.until = seconds ? Date.now() / 1000 + seconds : undefined;
    } else {
      if (
        typeof role !== "string" ||
        role === "everyone" ||
        role === "admins" ||
        !guild.groups.has(role)
      )
        throw invalidCommand();
      if (action === "add") membership.roles.add(role);
      else membership.roles.delete(role);
    }
  }

  guild.snapshots.clear();
  return { ok: true };
});
