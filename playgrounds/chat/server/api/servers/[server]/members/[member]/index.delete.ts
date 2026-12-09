import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { user, doc } = await moderate(event, "member:kick");
  const id = memberParam(event, doc, user);
  const member = await readMember(event, id);

  delete doc.members[id];
  doc.statements = doc.statements.filter(({ subject }) => subject !== id);
  const writes = [writeServer(event, doc)];
  if (member !== null) {
    member.servers = member.servers.filter((server) => server !== doc.id);
    writes.push(writeMember(event, member));
  }
  await Promise.all(writes);
});
