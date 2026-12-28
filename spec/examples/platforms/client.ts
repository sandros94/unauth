import type { H3 } from "h3";

import type { Application } from "../application/app.ts";

export interface Reply {
  status: number;
  body: unknown;
}

export interface Caller {
  get(path: string): Promise<Reply>;
  post(path: string, body: object): Promise<Reply>;
  put(path: string, body?: object): Promise<Reply>;
  delete(path: string): Promise<Reply>;
}

export function visitor(app: H3): Caller {
  return caller(app);
}

export async function signedIn(app: Application, user: string): Promise<Caller> {
  const code = await app.createLoginCode(user);
  const response = await app.request("/session", {
    method: "POST",
    headers: { authorization: `Bearer ${code}` },
  });
  if (response.status !== 200) throw new Error(`Sign-in failed with status ${response.status}.`);

  const body: unknown = await response.json();
  if (!body || typeof body !== "object" || !("token" in body) || typeof body.token !== "string") {
    throw new Error("Sign-in returned no session token.");
  }

  return caller(app, body.token);
}

function caller(app: H3, token?: string): Caller {
  async function send(method: string, path: string, body?: object): Promise<Reply> {
    const headers = new Headers({ "content-type": "application/json" });
    if (token) headers.set("authorization", `Bearer ${token}`);
    const response = await app.request(path, { method, headers, body: JSON.stringify(body) });
    if (response.headers.get("cache-control") !== "no-store") {
      throw new Error(`Missing no-store on ${method} ${path} (${response.status}).`);
    }
    const text = await response.text();

    return { status: response.status, body: text ? JSON.parse(text) : undefined };
  }

  return {
    get: (path) => send("GET", path),
    post: (path, body) => send("POST", path, body),
    put: (path, body) => send("PUT", path, body ?? {}),
    delete: (path) => send("DELETE", path),
  };
}
