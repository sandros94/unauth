export const PEOPLE = ["alice", "bob", "carol", "dave", "erin", "frank", "gina"] as const;
export const REACTIONS = ["+1", "heart", "laugh"] as const;
export const READ_ROOM = ["channel:view", "message:read"] as const;
export const CHAT = [...READ_ROOM, "message:send", "thread:send", "reaction:add"] as const;
export const MODERATION = [
  "member:timeout",
  "member:kick",
  "role:manage",
  "channel:manage",
] as const;
export const OVERWRITES = ["assign", "exclude", "deny"] as const;

export function sendPermission(parent?: string) {
  return parent ? "thread:send" : "message:send";
}
