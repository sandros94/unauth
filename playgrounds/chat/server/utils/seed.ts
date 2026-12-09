import { useKV } from "nitro/kv";
import { argon2Hash } from "unauth/argon2";
import { type Statement, placeKey } from "unauth/z";

export async function seedChat(): Promise<void> {
  const storage = useKV("chat");
  if (await storage.hasItem("seed")) return;
  const servers = SERVERS.map(serverDoc);
  const members = await Promise.all(
    people.map(async (person) => ({
      id: person.id,
      name: person.name,
      passwordHash: await argon2Hash("pw"),
      servers: servers.filter((server) => person.id in server.members).map(({ id }) => id),
    })),
  );
  const channels = servers.flatMap((server) =>
    server.channels.map((channel) => ({
      server: server.id,
      id: channel.id,
      place: channel.place,
      messages: [],
      threads: Object.fromEntries(
        channel.threads.map((thread) => [thread.id, { place: thread.place, messages: [] }]),
      ),
    })),
  );
  await Promise.all([
    ...servers.map((server) => storage.setItem(`servers:${server.id}`, server)),
    ...members.map((member) => storage.setItem(`members:${member.id}`, member)),
    ...channels.map((channel) =>
      storage.setItem(`channels:${channel.server}:${channel.id}`, channel),
    ),
  ]);
  await storage.setItem("seed", 1);
}

export function groupId(server: string, role: string): string {
  return `role:${server}:${role}`;
}

export function storedRoleName(server: string, role: string): string {
  return `${server}-${role}`;
}

interface SeedServer {
  id: string;
  name: string;
  categories: { id: string; name: string; channels: SeedChannel[] }[];
  channels: SeedChannel[];
  roles: { id: string; name: string; assigns?: string; entries?: string[] }[];
  members: Record<string, string[]>;
  overwrites: SeedOverwrite[];
}

interface SeedChannel {
  id: string;
  name: string;
  threads?: { id: string; name: string }[];
}

interface SeedOverwrite {
  kind: Statement["kind"];
  role: string;
  value: string;
  at: string[];
}

const SERVERS: SeedServer[] = [
  {
    id: "acme",
    name: "Acme Guild",
    categories: [
      {
        id: "lobby",
        name: "Lobby",
        channels: [
          { id: "welcome", name: "welcome" },
          { id: "chat", name: "chat", threads: [{ id: "faq", name: "faq" }] },
        ],
      },
      { id: "staff", name: "Staff", channels: [{ id: "staff-room", name: "staff-room" }] },
      {
        id: "archive",
        name: "Archive",
        channels: [
          { id: "old-news", name: "old-news" },
          { id: "hall-of-fame", name: "hall-of-fame" },
        ],
      },
    ],
    channels: [{ id: "random", name: "random" }],
    roles: [
      { id: "everyone", name: "everyone", assigns: "member" },
      { id: "admins", name: "Admins", assigns: "admin" },
      { id: "mods", name: "Moderators", assigns: "mod" },
      { id: "helpers", name: "Helpers", entries: ["member:timeout"] },
      { id: "quarantine", name: "Quarantine" },
    ],
    members: {
      alice: ["admins"],
      bob: [],
      carol: [],
      dave: ["mods", "quarantine"],
      erin: [],
      frank: ["mods"],
      gina: [],
    },
    overwrites: [
      { kind: "exclude", role: "everyone", value: "message:send", at: ["lobby", "welcome"] },
      { kind: "exclude", role: "everyone", value: "channel:view", at: ["staff"] },
      { kind: "exclude", role: "everyone", value: "channel:view", at: ["archive"] },
      { kind: "allow", role: "everyone", value: "message:read", at: ["archive", "hall-of-fame"] },
      { kind: "deny", role: "quarantine", value: "message:send", at: [] },
      { kind: "deny", role: "quarantine", value: "thread:send", at: [] },
    ],
  },
  {
    id: "globex",
    name: "Globex Lounge",
    categories: [],
    channels: [{ id: "lounge", name: "lounge" }],
    roles: [{ id: "everyone", name: "everyone", assigns: "member" }],
    members: { alice: [], gina: [] },
    overwrites: [],
  },
  {
    id: "initech",
    name: "Initech",
    categories: [],
    channels: [{ id: "cubicles", name: "cubicles" }],
    roles: [{ id: "everyone", name: "everyone", assigns: "member" }],
    members: { bob: [] },
    overwrites: [],
  },
];

function serverDoc(seed: SeedServer): ServerDoc {
  const place = placeKey({ server: seed.id });
  const channel = (entry: SeedChannel, under: string, category?: string): ChannelEntry => {
    const at = placeKey({ channel: entry.id }, { under });
    return {
      id: entry.id,
      name: entry.name,
      ...(category === undefined ? {} : { category }),
      place: at,
      threads: (entry.threads ?? []).map((thread) => ({
        id: thread.id,
        name: thread.name,
        place: placeKey({ thread: thread.id }, { under: at }),
      })),
    };
  };
  const sections = seed.categories.map((category) => {
    const at = placeKey({ category: category.id }, { under: place });
    return {
      category: { id: category.id, name: category.name, place: at },
      channels: category.channels.map((entry) => channel(entry, at, category.id)),
    };
  });
  const categories = sections.map(({ category }) => category);
  const channels = [
    ...sections.flatMap((section) => section.channels),
    ...seed.channels.map((entry) => channel(entry, place)),
  ];
  const placeOf = (path: string[]) => {
    if (path.length === 0) return place;
    const [first, second] = path;
    const found =
      second === undefined
        ? (categories.find(({ id }) => id === first) ?? channels.find(({ id }) => id === first))
        : channels.find(({ id }) => id === second);
    if (found === undefined)
      throw new Error(`The seed of ${seed.id} names no channel or category at ${path.join("/")}.`);
    return found.place;
  };
  const statements: Statement[] = [
    ...seed.roles.flatMap((role) => {
      const assigns = role.entries ? storedRoleName(seed.id, role.id) : role.assigns;
      return assigns === undefined
        ? []
        : [{ kind: "assign" as const, subject: groupId(seed.id, role.id), value: assigns, place }];
    }),
    ...seed.overwrites.map((overwrite) => ({
      kind: overwrite.kind,
      subject: groupId(seed.id, overwrite.role),
      value: overwrite.value,
      place: placeOf(overwrite.at),
    })),
  ];
  return {
    id: seed.id,
    name: seed.name,
    place,
    categories,
    channels,
    roles: seed.roles.map(({ id, name }) => ({ id, name })),
    members: Object.fromEntries(
      Object.entries(seed.members).map(([id, roles]) => {
        const person = people.find((entry) => entry.id === id);
        if (person === undefined) throw new Error(`The seed of ${seed.id} names no person ${id}.`);
        return [id, { name: person.name, roles }];
      }),
    ),
    storedRoles: seed.roles.flatMap((role) =>
      role.entries ? [{ name: storedRoleName(seed.id, role.id), entries: role.entries }] : [],
    ),
    statements,
  };
}
