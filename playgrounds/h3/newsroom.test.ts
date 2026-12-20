import { DatabaseSync } from "node:sqlite";
import { serve } from "h3";
import { expect, it } from "vitest";
import { newsroom } from "./newsroom.ts";

it("uses current editorial permissions on the same signed-in session", async () => {
  const db = new DatabaseSync(":memory:");
  const { app, codes } = await newsroom(db);
  const server = serve(app, { hostname: "127.0.0.1", port: 0, silent: true });
  try {
    await server.ready();
    const post = (path: string, token: string) =>
      fetch(new URL(path, server.url), {
        method: "POST",
        headers: { authorization: `Bearer ${token}` },
      });
    const login = async (code: string) => {
      const response = await post("/sessions", code);
      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toBe("no-store");
      return response.text();
    };
    const author = await login(codes.author);
    const editor = await login(codes.editor);
    expect((await post("/sessions", codes.author)).status).toBe(401);
    expect((await post("/posts/first/publish", codes.author)).status).toBe(401);
    expect((await post("/posts/first/publish", author)).status).toBe(200);
    expect((await post("/posts/first/publish", author)).status).toBe(409);
    expect((await post("/posts/other/publish", author)).status).toBe(403);
    expect((await post("/posts/other/publish", editor)).status).toBe(200);
    expect((await post("/authors/author/suspend", author)).status).toBe(403);
    expect((await post("/authors/missing/suspend", editor)).status).toBe(404);
    expect((await post("/authors/author/suspend", editor)).status).toBe(200);
    expect((await post("/authors/author/suspend", editor)).status).toBe(200);
    expect(db.prepare("SELECT count(*) AS n FROM statements WHERE kind = 'deny'").get()?.n).toBe(1);
    expect((await post("/posts/next/publish", author)).status).toBe(403);
    expect(db.prepare("SELECT id, published FROM posts ORDER BY id").all()).toEqual([
      { id: "first", published: 1 },
      { id: "next", published: 0 },
      { id: "other", published: 1 },
    ]);
    expect((await post("/posts/next/publish", editor)).status).toBe(200);
    db.exec("UPDATE sessions SET expires = 0");
    expect((await post("/posts/next/publish", editor)).status).toBe(401);
  } finally {
    await server.close();
    db.close();
  }
});
