import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { sqlAgreed } from "../check.ts";
import { signedIn, visitor } from "../client.ts";
import { createAppendixA1 } from "./app.ts";

afterAll(sqlAgreed);

const assignment = { subject: "assistant", permission: "post:publish" };
const draft = { id: "1", status: "draft" };
const published = { id: "1", status: "publish" };

describe("A.1: one person and an assistant, no places", () => {
  let site: ReturnType<typeof createAppendixA1>;

  beforeEach(() => {
    site = createAppendixA1();
  });

  afterEach(() => {
    vi.useRealTimers();
    site.db.close();
  });

  it("lets the assistant read and draft, but not publish or grant itself access", async () => {
    const assistant = await signedIn(site.app, "assistant");

    expect(await assistant.get("/posts/1")).toEqual({ status: 200, body: draft });
    expect(await assistant.post("/posts", {})).toEqual({
      status: 201,
      body: { id: "2", status: "draft" },
    });
    expect((await assistant.post("/allows", assignment)).status).toBe(403);
    expect((await assistant.post("/posts/1/publish", { user: "ed" })).status).toBe(403);
    expect((await assistant.get("/posts/1")).body).toEqual(draft);
  });

  it("lets Ed publish through the root wildcard", async () => {
    const ed = await signedIn(site.app, "ed");

    expect((await ed.get("/session")).body).toEqual({ read: true, draft: true, publish: true });
    expect(await ed.post("/posts/1/publish", {})).toEqual({ status: 200, body: published });
    expect((await ed.get("/posts/1")).body).toEqual(published);
  });

  it("checks current assignments for publication even while sign-in grants still say no", async () => {
    const assistant = await signedIn(site.app, "assistant");
    const ed = await signedIn(site.app, "ed");
    const original = { read: true, draft: true, publish: false };

    expect((await assistant.get("/session")).body).toEqual(original);
    expect((await assistant.post("/posts/1/publish", {})).status).toBe(403);

    expect(await ed.post("/allows", assignment)).toEqual({ status: 200, body: assignment });
    expect((await assistant.get("/session")).body).toEqual(original);
    expect(await assistant.post("/posts/1/publish", {})).toEqual({ status: 200, body: published });

    const renewed = await signedIn(site.app, "assistant");

    expect((await renewed.get("/session")).body).toEqual({ ...original, publish: true });
  });

  it("refuses unknown recipients and permissions outside the delegation form", async () => {
    const ed = await signedIn(site.app, "ed");

    expect((await ed.post("/allows", { ...assignment, subject: "absent" })).status).toBe(404);
    expect((await ed.post("/allows", { ...assignment, permission: "*" })).status).toBe(400);
    expect((await ed.post("/allows", { ...assignment, permission: "access:manage" })).status).toBe(
      400,
    );
    expect((await ed.post("/allows", { ...assignment, permission: 1 })).status).toBe(400);
    expect((await ed.post("/allows", assignment)).status).toBe(200);
  });

  it("requires a one-use sign-in code, not a caller-supplied identity", async () => {
    const guest = visitor(site.app);

    expect((await guest.post("/session", { user: "ed" })).status).toBe(401);
    expect((await guest.get("/posts/1")).status).toBe(401);
    expect((await guest.post("/allows", assignment)).status).toBe(401);

    const code = await site.app.createLoginCode("ed");
    const headers = { authorization: `Bearer ${code}` };

    expect((await site.app.request("/session", { method: "POST", headers })).status).toBe(200);
    expect((await site.app.request("/session", { method: "POST", headers })).status).toBe(401);
  });

  it("rejects an unused code at its five-minute deadline", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const code = await site.app.createLoginCode("assistant");
    const headers = { authorization: `Bearer ${code}` };

    vi.setSystemTime(Date.now() + 5 * 60_000);

    expect((await site.app.request("/session", { method: "POST", headers })).status).toBe(401);
  });

  it("expires the session for both snapshot reads and writes after 30 minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const ed = await signedIn(site.app, "ed");

    expect((await ed.get("/posts/1")).status).toBe(200);
    vi.setSystemTime(Date.now() + 30 * 60_000);
    expect((await ed.get("/posts/1")).status).toBe(401);
    expect((await ed.post("/posts/1/publish", {})).status).toBe(401);
  });
});
