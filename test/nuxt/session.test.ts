import { describe, expect, it } from "vitest";
import {
  cookieHeader,
  forwardCookies,
  localRequest,
  moveCookies,
  publicView,
  requireLocalRequest,
  sessionFetchHeaders,
  suppliedView,
} from "../../src/nuxt/runtime/session.ts";

describe("public session input", () => {
  it("only accepts a matching explicitly supplied view", () => {
    const view = { signedIn: true, user: { name: "Irene" } };
    const event = { context: { unauth: { path: "/me", view } } };
    expect(suppliedView(undefined, "/me")).toBeUndefined();
    expect(suppliedView({}, "/me")).toBeUndefined();
    expect(suppliedView({ context: { unauth: { path: "/me" } } }, "/me")).toBeUndefined();
    expect(suppliedView({ context: {} }, "/me")).toBeUndefined();
    expect(suppliedView(event, "/other")).toBeUndefined();
    expect(suppliedView(event, undefined)).toBeUndefined();
    expect(suppliedView(event, "/me")).toEqual(view);
    expect(suppliedView({ context: { unauth: { view } } }, undefined)).toEqual(view);
  });
  it("retains explicit guests and omits unrelated fields", () => {
    const access = { decisions: [] };
    expect(publicView({ signedIn: false, access }, true)).toEqual({ signedIn: false, access });
    expect(publicView({ signedIn: true, access, extra: "unrelated" }, false)).toEqual({
      signedIn: true,
    });
    for (const data of [
      null,
      undefined,
      "<!doctype html>",
      {},
      { signedIn: 0 },
      { signedIn: true, access: null },
      { signedIn: "false" },
      { signedIn: false, user: {} },
    ]) {
      expect(() => publicView(data, true)).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    }
  });
});

describe("$sessionFetch requests", () => {
  it("keeps application headers separate from the managed request", () => {
    const headers = new Headers({ "x-workspace": "personal" });
    const request = sessionFetchHeaders("/api/switch", "/app/", headers);
    expect(request.get("x-workspace")).toBe("personal");
    request.set("cookie", "id=new");
    expect(headers.has("cookie")).toBe(false);
  });

  it("rejects unsafe destinations, custom credentials and shared renders", () => {
    for (const call of [
      () => sessionFetchHeaders("https://other.invalid/login", "/"),
      () => sessionFetchHeaders("//other.invalid/login", "/"),
      () => sessionFetchHeaders("/api/login", "https://other.invalid"),
      () => sessionFetchHeaders("/api/login", "/", { Cookie: "id=other" }),
      () => sessionFetchHeaders("/api/login", "/", undefined, true),
    ]) {
      expect(call).toThrow(expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }));
    }
  });
});

describe("managed cookie continuity", () => {
  it("replaces only the managed family, including shrinking and deletion", () => {
    const original = "a=1; id=old; id.1=one; id.2=two; id.20=other; id.0=x; not-id=4";
    const kept = "a=1; id.20=other; id.0=x; not-id=4";
    const jar = new Map([
      ["id", "__chunked__2"],
      ["id.1", "new"],
      ["id.2", "tail"],
    ]);
    const read = () => cookieHeader(original, "id", (key) => jar.get(key));
    expect(read()).toBe(kept + "; id=__chunked__2; id.1=new; id.2=tail");
    jar.set("id", "short");
    expect(read()).toBe(kept + "; id=short");
    jar.clear();
    expect(read()).toBe(kept);
  });
  it("forwards replacements and deletions to success and error responses only for the selected cookie", () => {
    const headers = new Headers({ "set-cookie": "theme=light" });
    const errHeaders = new Headers();
    const lines = ["id=short; Secure", "id.1=; Max-Age=0", "id.16=; Max-Age=0"];
    forwardCookies({ headers, errHeaders }, "id", [
      ...lines,
      "id.17=x",
      "id.01=x",
      "id.other=x",
      "theme=dark",
    ]);
    forwardCookies({ headers, errHeaders }, "id", ["id=last"]);
    expect(headers.getSetCookie()).toEqual(["theme=light", ...lines, "id=last"]);
    expect(errHeaders.getSetCookie()).toEqual([...lines, "id=last"]);
  });
  it("puts middleware cookies before renderer changes even when Nitro merges middleware headers last", () => {
    const outer = new Headers({ "set-cookie": "theme=dark" });
    outer.append("set-cookie", "id=second");
    outer.append("set-cookie", "id.1=; Max-Age=0");
    const inner = new Headers();
    moveCookies(outer, inner, "id");
    inner.append("set-cookie", "id=third");
    expect(inner.getSetCookie()).toEqual(["id=second", "id.1=; Max-Age=0", "id=third"]);
    expect(outer.getSetCookie()).toEqual(["theme=dark"]);
    expect(outer.get("cache-control")).toBe("no-store");
    const moved = new Headers();
    moveCookies(moved, inner, "id");
    expect(moved.get("cache-control")).toBe("no-store");
    moveCookies(inner, inner, "id");
    expect(inner.getSetCookie().at(-1)).toBe("id=third");
  });
  it("only participates in local requests, not redirects or alternative transports", () => {
    for (const input of [
      "//example.org/",
      "https://example.org",
      "/\\example.org",
      "/\texample.org",
      "/a/..//example.org",
      "relative",
      new Request("https://example.org"),
    ])
      expect(() => requireLocalRequest(input, {})).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    for (const options of [
      { baseURL: "//example.org" },
      { baseURL: "https://example.org" },
      { baseURL: "/other" },
      { redirect: "follow" },
      { credentials: "omit" },
    ])
      expect(localRequest("/me", options)).toBe(false);
    expect(localRequest("/me?x=1", { baseURL: "/" })).toBe(true);
    expect(localRequest("/me", {})).toBe(true);
  });
  it("accepts Nuxt's configured local base but not a different or nonlocal base", () => {
    expect(localRequest("/me", { baseURL: "/portal/" }, "/portal/")).toBe(true);
    expect(localRequest("/me", { baseURL: "/other/" }, "/portal/")).toBe(false);
    for (const baseURL of ["https://example.org", "//example.org", "/a/..//example.org", "/\\x/"])
      expect(localRequest("/me", { baseURL }, baseURL)).toBe(false);
  });
});
