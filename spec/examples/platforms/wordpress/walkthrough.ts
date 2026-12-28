import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";

import { sqlAgreed } from "../check.ts";
import { type Caller, signedIn, visitor } from "../client.ts";
import { createWordPress } from "./app.ts";
import { CAPABILITIES as cap } from "./authz.ts";

afterAll(sqlAgreed);

describe("WordPress: one site with editable roles", () => {
  let site: ReturnType<typeof createWordPress>;

  beforeEach(() => {
    site = createWordPress();
  });

  afterEach(() => site.db.close());

  function as(user: string) {
    return signedIn(site.app, user);
  }

  it("serves published posts to everyone and requires sign-in for unpublished posts and writes", async () => {
    const guest = visitor(site.app);

    expect(await guest.get("/posts/1")).toEqual({
      status: 200,
      body: { id: 1, author: "arthur", status: "publish", title: "Hello world" },
    });
    expect(await listed(guest)).toEqual([1, 5, 10]);
    expect((await guest.get("/posts/2")).status).toBe(401);
    expect((await guest.get("/posts/3")).status).toBe(401);
    expect((await guest.post("/posts", { title: "Guest", author: "adele" })).status).toBe(401);
    expect((await guest.put("/posts/1", { title: "Guest" })).status).toBe(401);
    expect((await guest.delete("/posts/1")).status).toBe(401);
    expect((await guest.post("/users", { user: "guest" })).status).toBe(401);
    expect((await guest.put("/users/sam/role", { role: "author" })).status).toBe(401);
  });

  it("adds only readable private posts to the public list", async () => {
    const sam = await as("sam");
    const arthur = await as("arthur");
    const edgar = await as("edgar");

    expect(await listed(sam)).toEqual([1, 5, 10]);
    expect(await listed(arthur)).toEqual([1, 3, 5, 10]);
    expect(await listed(edgar)).toEqual([1, 3, 5, 7, 10]);
    expect((await arthur.get("/posts/3")).status).toBe(200);
    expect((await arthur.get("/posts/7")).status).toBe(403);
    expect((await sam.get("/posts/3")).status).toBe(403);
    expect((await edgar.get("/posts/7")).status).toBe(200);
  });

  it("lets authors read their drafts and requires edit access for other people's drafts", async () => {
    const arthur = await as("arthur");
    const edgar = await as("edgar");
    const sam = await as("sam");

    expect((await arthur.get("/posts/2")).status).toBe(200);
    expect((await edgar.get("/posts/2")).status).toBe(200);
    expect(await sam.get("/posts/2")).toMatchObject({
      status: 403,
      body: { message: "Sorry, you are not allowed to do that." },
    });
  });

  it("lets contributors create and delete their own drafts, but not delete someone else's", async () => {
    const connie = await as("connie");
    const sam = await as("sam");

    expect(await connie.post("/posts", { title: "Connie's notes", author: "otto" })).toEqual({
      status: 201,
      body: { id: 11, author: "connie", status: "draft", title: "Connie's notes" },
    });
    expect((await sam.post("/posts", { title: "Sam's post" })).status).toBe(403);
    expect(await connie.delete("/posts/11")).toEqual({ status: 200, body: { id: 11 } });
    expect((await connie.get("/posts/11")).status).toBe(404);
    expect((await connie.delete("/posts/4")).status).toBe(403);
    expect((await (await as("otto")).get("/posts/4")).status).toBe(200);
  });

  it("rechecks the stored status when an editor publishes a contributor's pitch", async () => {
    const connie = await as("connie");
    const edgar = await as("edgar");
    const title = "Connie's pitch, revised";

    expect((await connie.put("/posts/6", { title })).status).toBe(200);
    expect((await connie.put("/posts/4", { title: "Otto's draft, by Connie" })).status).toBe(403);
    expect((await connie.put("/posts/6", { status: "publish" })).status).toBe(403);
    expect((await connie.put("/posts/6", { status: "future" })).status).toBe(403);
    expect((await connie.put("/posts/6", { status: "private" })).status).toBe(403);
    expect((await connie.get("/posts/6")).body).toMatchObject({ title, status: "pending" });

    expect(await edgar.put("/posts/6", { status: "publish" })).toEqual({
      status: 200,
      body: { id: 6, author: "connie", status: "publish", title },
    });
    expect((await connie.put("/posts/6", { title: "Too late" })).status).toBe(403);
    expect((await connie.delete("/posts/6")).status).toBe(403);
    expect((await connie.get("/posts/6")).body).toMatchObject({ title });
  });

  it("distinguishes editing published posts from editing other people's posts", async () => {
    const arthur = await as("arthur");
    const edgar = await as("edgar");
    const adele = await as("adele");

    expect(await arthur.put("/posts/2", { status: "publish" })).toMatchObject({
      status: 200,
      body: { id: 2, status: "publish" },
    });
    expect((await arthur.put("/posts/1", { title: "Hello again" })).status).toBe(200);
    expect((await arthur.put("/posts/5", { title: "Otto's story, by Arthur" })).status).toBe(403);
    expect((await arthur.put("/posts/4", { title: "Otto's draft, by Arthur" })).status).toBe(403);
    expect((await edgar.put("/posts/5", { title: "Otto's story, edited" })).status).toBe(200);
    expect((await edgar.put("/posts/7", { title: "Private" })).status).toBe(403);
    expect((await adele.put("/posts/7", { title: "Otto's notes, reviewed" })).status).toBe(200);
    expect(await adele.delete("/posts/5")).toEqual({ status: 200, body: { id: 5 } });
  });

  it("requires both capabilities for another author's scheduled post", async () => {
    const edgar = await as("edgar");
    const arthur = await as("arthur");

    expect((await arthur.put("/posts/2", { status: "future" })).status).toBe(200);
    expect((await visitor(site.app).get("/posts/2")).status).toBe(401);
    expect(await listed(visitor(site.app))).toEqual([1, 5, 10]);
    site.roles.addRole("copyeditor", [cap.edit_others_posts, cap.delete_others_posts]);
    const adele = await as("adele");
    expect((await adele.put("/users/edgar/role", { role: "copyeditor" })).status).toBe(200);
    expect((await edgar.put("/posts/2", { title: "Scheduled" })).status).toBe(403);
    expect((await edgar.delete("/posts/2")).status).toBe(403);
    expect((await edgar.delete("/posts/3")).status).toBe(403);

    site.roles.addCap("copyeditor", cap.edit_published_posts);
    site.roles.addCap("copyeditor", cap.delete_published_posts);
    site.roles.addCap("copyeditor", cap.delete_private_posts);
    expect((await edgar.put("/posts/2", { title: "Scheduled" })).status).toBe(200);
    expect((await edgar.delete("/posts/2")).status).toBe(200);
    expect((await edgar.delete("/posts/3")).status).toBe(200);
  });

  it("keeps personal grants and exclusions when replacing a role", async () => {
    const dora = await as("dora");
    const cora = await as("cora");
    const adele = await as("adele");

    expect((await dora.put("/posts/8", { status: "publish" })).status).toBe(403);
    expect((await dora.put("/posts/10", { title: "Dora's story, revised" })).status).toBe(200);
    expect(await cora.put("/posts/9", { status: "publish" })).toMatchObject({
      status: 200,
      body: { id: 9, status: "publish" },
    });

    expect((await adele.put("/users/dora/role", { role: "editor" })).status).toBe(200);
    expect((await dora.put("/posts/8", { status: "publish" })).status).toBe(403);
    expect((await adele.put("/users/cora/role", { role: "subscriber" })).status).toBe(200);
    expect((await cora.post("/posts", { title: "Another draft" })).status).toBe(403);
    expect((await adele.put("/users/cora/role", { role: "contributor" })).status).toBe(200);
    expect((await cora.post("/posts", { title: "Another draft" })).status).toBe(201);
    expect((await cora.put("/posts/11", { status: "publish" })).status).toBe(200);
  });

  it("creates a subscriber with the site's default role and lists the current publications", async () => {
    const adele = await as("adele");
    const edgar = await as("edgar");

    expect((await edgar.post("/users", { user: "ned" })).status).toBe(403);
    expect((await edgar.put("/posts/2", { status: "publish" })).status).toBe(200);
    expect((await edgar.put("/posts/6", { status: "publish" })).status).toBe(200);
    expect((await edgar.put("/posts/9", { status: "publish" })).status).toBe(200);
    expect((await adele.delete("/posts/5")).status).toBe(200);
    expect(await adele.post("/users", { user: "nora", role: "administrator" })).toEqual({
      status: 201,
      body: { user: "nora", role: "subscriber" },
    });
    expect((await adele.post("/users", { user: "nora" })).status).toBe(409);

    const nora = await as("nora");
    expect((await nora.post("/posts", { title: "Nora's post" })).status).toBe(403);
    expect(await listed(nora)).toEqual([1, 2, 6, 9, 10]);
  });

  it("applies promotions immediately and rejects roles outside the site's declarations", async () => {
    const adele = await as("adele");
    const edgar = await as("edgar");
    const sam = await as("sam");

    expect((await edgar.put("/users/connie/role", { role: "editor" })).status).toBe(403);
    expect((await adele.put("/users/nobody/role", { role: "author" })).status).toBe(404);
    expect((await sam.post("/posts", { title: "Sam's first post" })).status).toBe(403);
    expect(await adele.put("/users/sam/role", { role: "author" })).toEqual({
      status: 200,
      body: { user: "sam", role: "author" },
    });
    expect((await sam.post("/posts", { title: "Sam's first post" })).status).toBe(201);

    for (const role of ["overlord", "*", cap.promote_users, "constructor"]) {
      expect(await adele.put("/users/sam/role", { role })).toMatchObject({
        status: 400,
        body: {
          message: "Sorry, you are not allowed to give users that role.",
          data: { issues: [{ code: "ERR_AUTHZ_ROLE_INVALID", path: ["value"] }] },
        },
      });
    }

    expect((await sam.put("/posts/11", { status: "publish" })).status).toBe(200);
    expect((await sam.post("/users", { user: "ned" })).status).toBe(403);
  });

  it("requires the proposed role itself to confer promote_users for a self-change", async () => {
    const adele = await as("adele");
    const elena = await as("elena");

    expect(await adele.put("/users/adele/role", { role: "subscriber" })).toMatchObject({
      status: 403,
      body: { message: "Sorry, you cannot remove your own role." },
    });
    expect((await adele.put("/posts/7", { title: "Still an administrator" })).status).toBe(200);
    expect((await elena.put("/users/elena/role", { role: "subscriber" })).status).toBe(403);
    expect((await adele.put("/users/adele/role", { role: "administrator" })).status).toBe(200);
  });

  it("lets a promoter give another user capabilities the promoter lacks", async () => {
    const elena = await as("elena");
    const cora = await as("cora");
    const title = "Otto's notes, by Cora";

    expect((await elena.put("/posts/7", { title })).status).toBe(403);
    expect((await cora.put("/posts/7", { title })).status).toBe(403);
    expect(await elena.put("/users/cora/role", { role: "administrator" })).toEqual({
      status: 200,
      body: { user: "cora", role: "administrator" },
    });
    expect((await cora.put("/posts/7", { title })).status).toBe(200);
  });

  it("applies a role edit and reset to all holders without replacing their sessions", async () => {
    const arthur = await as("arthur");
    const otto = await as("otto");

    expect((await arthur.get("/posts/7")).status).toBe(403);
    site.roles.addCap("author", cap.read_private_posts);
    expect((await arthur.get("/posts/7")).status).toBe(200);
    expect((await otto.get("/posts/3")).status).toBe(200);
    site.roles.resetRole("author");
    expect((await arthur.get("/posts/7")).status).toBe(403);
    expect((await otto.get("/posts/3")).status).toBe(403);
  });

  it("assigns a new site role and keeps private lists consistent with individual reads", async () => {
    const adele = await as("adele");
    expect((await adele.post("/users", { user: "nora" })).status).toBe(201);
    const nora = await as("nora");

    expect((await nora.get("/posts/7")).status).toBe(403);
    site.roles.addRole("reviewer", [cap.read, cap.read_private_posts]);
    expect(await adele.put("/users/nora/role", { role: "reviewer" })).toEqual({
      status: 200,
      body: { user: "nora", role: "reviewer" },
    });
    expect((await nora.get("/posts/7")).status).toBe(200);

    const arthur = await as("arthur");
    site.roles.addRole("inactive", []);
    expect((await adele.put("/users/arthur/role", { role: "inactive" })).status).toBe(200);
    expect((await arthur.get("/posts/3")).status).toBe(403);
    expect(await listed(arthur)).toEqual([1, 5, 10]);
  });

  it("rolls back invalid declarations and never publishes a catalog before commit", async () => {
    const arthur = await as("arthur");
    const stored = site.db.prepare("SELECT entries FROM roles WHERE name = 'author'");
    const previous = stored.get();

    expect(() => site.roles.addRole("cycle", ["cycle"])).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_CATALOG_INVALID" }),
    );
    expect(site.db.prepare("SELECT 1 FROM roles WHERE name = 'cycle'").get()).toBeUndefined();

    // A deferred constraint fails after the candidate catalog has been prepared.
    site.db.exec(`
      CREATE TABLE audit (editor TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED);
      CREATE TRIGGER audit_role AFTER UPDATE ON roles BEGIN
        INSERT INTO audit VALUES ('unknown');
      END;
    `);
    expect(() => site.roles.addCap("author", cap.read_private_posts)).toThrow(/FOREIGN KEY/);
    expect(stored.get()).toEqual(previous);
    expect((await arthur.get("/posts/7")).status).toBe(403);
  });
});

async function listed(caller: Caller) {
  const { status, body } = await caller.get("/posts");
  expect(status).toBe(200);
  if (!Array.isArray(body)) throw new TypeError("Expected a list of posts.");

  return body.map((post: unknown) => {
    if (!post || typeof post !== "object" || !("id" in post))
      throw new TypeError("Missing post ID.");
    return post.id;
  });
}
