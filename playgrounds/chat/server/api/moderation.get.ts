import { createError, defineHandler } from "nuxt/server";

import { authz, sessionRequire } from "#unauth/server";

export default defineHandler(async (event) => {
  privateResponse(event);
  const { user } = await sessionRequire(event);
  const actor = requireGuild(event, user.id);
  const { guild } = actor;
  const { can } = authz.with(getAccess(actor));
  if (!can(MODERATION, guild.target).some(Boolean))
    throw createError({ status: 403, message: "Moderator access required." });
  const now = Date.now() / 1000;
  const manageRoles = can("role:manage", guild.target);
  const manageChannels = can("channel:manage", guild.target);

  return {
    members: [...guild.members].map(([id, member]) => ({
      id,
      protected: member.roles.has("admins"),
      roles: manageRoles ? [...member.roles] : undefined,
      until: member.until && member.until > now ? member.until : undefined,
    })),
    groups:
      manageRoles || manageChannels
        ? [...guild.groups].map(([role, group]) => ({
            role,
            subject: groupSubject(guild, role),
            permissions: manageRoles && group.editable ? group.permissions : undefined,
          }))
        : [],
    targets: manageChannels
      ? [
          ...[...guild.categories].map(([id, target]) => ({ id, target })),
          ...guild.rooms.values(),
        ].map(({ id, target }) => ({
          id,
          rules: [...(guild.overwrites.get(target.key)?.values() ?? [])]
            .flat()
            .map(({ subject, value, kind }) => ({ subject, value, kind })),
        }))
      : [],
  };
});
