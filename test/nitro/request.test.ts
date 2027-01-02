import { mockEvent } from "nitro/h3";
import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { inspectConfig } from "../../src/nitro/_internal/config.ts";
import { defineUnauthConfig, type ServerFor } from "../../src/nitro/config.ts";
import { authorization } from "../../src/nitro/runtime/authorization.ts";
import { requestAuthorization } from "../../src/nitro/runtime/request.ts";
import type { EvidenceQuery } from "../../src/z/question.ts";

const catalog = {
  permissions: ["draft:read", "draft:share"],
  roles: { editor: ["draft:read", "draft:share"] },
  places: { "/": ["draft"] },
} as const;
const reader = authorization(catalog);
const target = reader.place({ draft: "notes" });
const row = { subject: 0, kind: "assign", value: "draft:read", id: 8 } as const;
const event = () => mockEvent("https://app.test/");
const invalid = { code: "ERR_UNAUTH_CONFIG_INVALID" };

describe("request authorization", () => {
  it("inspects named resolver capabilities without executing them", () => {
    const source =
      "export default defineUnauthConfig({authz:{catalog,resolve:{subject,evidence}}})";
    expect(inspectConfig(source, "app.ts")).toEqual({ authz: { resolve: true } });
    for (const fields of ["", "...hooks", "unknown", "subject,subject"]) {
      expect(() => inspectConfig(source.replace("subject,evidence", fields), "app.ts")).toThrow(
        expect.objectContaining(invalid),
      );
    }
  });

  it("binds lazily, dispatches by capability and keeps explicit zero separate from the current actor", async () => {
    const subject = vi.fn(() => "guest");
    const evidence = vi.fn(() => ({ rules: [row] }));
    const subjectWithEvidence = vi.fn(() => ({ subject: 0, rules: [] }));
    const authz = requestAuthorization(catalog, { subject, evidence, subjectWithEvidence });
    const e = event();
    const access = authz.for(e);
    expect(subject).not.toHaveBeenCalled();
    expect(subjectWithEvidence).not.toHaveBeenCalled();
    expect(await access.can([])).toEqual([]);
    expect(await authz.for(e, { subject: 0 }).can("draft:read")).toBe(true);
    expect(subjectWithEvidence).not.toHaveBeenCalled();
    expect(await access.can("draft:read")).toBe(false);
    expect(subject).not.toHaveBeenCalled();
    expect(await access.subject()).toBe("guest");
    expect(subject).toHaveBeenCalledExactlyOnceWith({ event: e });
    expect(subjectWithEvidence).toHaveBeenCalledExactlyOnceWith({
      event: e,
      query: { question: expect.any(Object), at: expect.any(Number) },
    });
    expect(evidence).toHaveBeenCalledOnce();
    // @ts-expect-error Supplying an invalid subject must not select the default actor.
    expect(() => authz.for(e, { subject: undefined })).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_MALFORMED" }),
    );
  });

  it("keeps getter-backed relationships and branches with either resolver", async () => {
    const miss = reader.issue({ subject: 0, rules: [] }, []);
    class Selection {
      rules = [row];
      get links() {
        return [];
      }
      get branches() {
        return branches;
      }
    }

    class JointSelection extends Selection {
      get subject() {
        return selected;
      }
    }

    let selected = 1;
    let branches: { grants: typeof miss }[] = [];
    const authz = requestAuthorization(catalog, {
      evidence: () => new Selection(),
      subjectWithEvidence: () => new JointSelection(),
    });

    for (const access of [
      () => authz.for(event()),
      () => authz.for(event(), { subject: selected }),
    ]) {
      selected = 1;
      branches = [];
      expect(await access().can("draft:read")).toBe(false);
      selected = 0;
      expect(await access().can("draft:read")).toBe(true);
      branches = [{ grants: miss }];
      expect(await access().can("draft:read")).toBeUndefined();
      branches = [{ grants: { ...miss, exp: 0 } }];
      await expect(access().can("draft:read")).rejects.toMatchObject({
        code: "ERR_AUTHZ_GRANTS_INACTIVE",
      });
    }
  });

  it("reads a snapshot getter once and refuses a mix of grants and direct fields", async () => {
    const grants = reader.issue({ subject: 0, rules: [row] });
    const load = vi.fn(() => grants);
    class Snapshot {
      get grants() {
        return load();
      }
    }

    const authz = requestAuthorization(catalog, { evidence: () => new Snapshot() });
    expect(await authz.for(event(), { subject: 0 }).can("draft:read")).toBe(true);
    expect(load).toHaveBeenCalledOnce();

    const mixed = Object.assign(new Snapshot(), { rules: [row] });
    // @ts-expect-error Use separate branches to combine direct evidence and grants.
    const bad = requestAuthorization(catalog, { evidence: () => mixed });
    await expect(bad.for(event(), { subject: 0 }).can("draft:read")).rejects.toMatchObject({
      code: "ERR_AUTHZ_MALFORMED",
    });
  });

  it("uses one subject snapshot for the cache key and the evidence lookup", async () => {
    const authz = requestAuthorization(catalog, {
      evidence({ query: { subject } }) {
        return { rules: subject === 0 ? [row] : [] };
      },
    });
    const e = event();
    let next = 0;
    const access = authz.for(e, {
      get subject() {
        return next++;
      },
    });
    expect(await access.can("draft:read")).toBe(true);
    expect(await authz.for(e, { subject: 1 }).can("draft:read")).toBe(false);
    expect(next).toBe(1);
    // @ts-expect-error No default subject was configured.
    expect(() => authz.for(e)).toThrow(expect.objectContaining(invalid));
  });

  it("uses a local preparation across targets but reselects candidates from a foreign catalog", async () => {
    const incoming = authorization({ permissions: ["draft:read"] }).related("draft:read");
    expect(incoming.values).not.toContain("editor");
    const selected: EvidenceQuery[] = [];
    const authz = requestAuthorization(catalog, {
      evidence({ query }) {
        selected.push(query);
        return { rules: [{ ...row, value: "editor" }] };
      },
    });
    const local = authz.related("draft:read");
    const access = authz.for(event(), { subject: 0 });
    expect(await access.can(local, target)).toBe(true);
    expect(await access.can(local, "/draft=two")).toBe(true);
    expect(await access.can(incoming, "/draft=three")).toBe(true);
    expect(selected[0]?.question).toBe(local);
    expect(selected[1]?.question).toBe(local);
    expect(selected[2]?.question).not.toBe(incoming);
    expect(selected[2]?.question.values).toContain("editor");
  });

  it("selects and evaluates the same prepared question and target after resolving the subject", async () => {
    const question = reader.related(["draft:read", "draft:share", "draft:read"]);
    const calls: string[] = [];
    const authz = requestAuthorization(catalog, {
      async subject() {
        await Promise.resolve();
        calls.push("subject");
        return 0;
      },
      evidence({ query: q }) {
        calls.push("evidence");
        expect(q.subject).toBe(0);
        expect(q.target).toBe(target);
        expect(q.question.input).toEqual(question.input);
        expect(q.question.values).toContain("editor");
        return { rules: [row] };
      },
    });
    const access = authz.for(event());
    expect(await access.can(question, target)).toEqual([true, false, true]);
    expect(calls).toEqual(["subject", "evidence"]);
  });

  it("validates before any resolution, even for cached questions and copied inputs", async () => {
    const joint = vi.fn(() => ({ subject: 0, rules: [row] }));
    const authz = requestAuthorization(catalog, { subjectWithEvidence: joint });
    const access = authz.for(event());
    const q = authz.related("draft:read");
    expect(await access.can(q, target)).toBe(true);
    await expect(access.can({ ...q }, target)).rejects.toMatchObject({
      code: "ERR_AUTHZ_MALFORMED",
    });
    await expect(access.can(q, { ...target })).rejects.toMatchObject({
      code: "ERR_AUTHZ_MALFORMED",
    });
    await expect(access.can(q, "/folder=1")).rejects.toMatchObject({
      code: "ERR_AUTHZ_PLACE_OUTSIDE",
    });
    // @ts-expect-error Unknown permission.
    await expect(access.can("draft:red")).rejects.toMatchObject({
      code: "ERR_AUTHZ_PERMISSION_UNKNOWN",
    });
    expect(joint).toHaveBeenCalledOnce();
  });

  it("reuses the selection instant for repeated checks but not across resets, events or lists", async () => {
    let now = 1000;
    const clock = vi.spyOn(Date, "now").mockImplementation(() => now);
    try {
      const times: number[] = [];
      const authz = requestAuthorization(catalog, {
        subjectWithEvidence({ query }) {
          times.push(query.at);
          // Changing the hook's copy must not change the instant used to evaluate the result.
          Object.assign(query, { at: 2 });
          now = 2000;
          return { subject: 0, rules: [{ ...row, expiresAt: 2 }] };
        },
      });
      const e = event();
      const initial = authz.for(e);
      for (let i = 0; i < 4; i++) expect(await authz.for(e).can("draft:read")).toBe(true);
      const decision = await initial.could("draft:read");
      expect(decision?.by).toMatchObject({ id: 8 });
      if (decision) decision.allowed = false;
      expect(await initial.can("draft:read")).toBe(true);
      expect(times).toEqual([1]);
      expect(await initial.can(["draft:read"])).toEqual([false]);
      expect(await authz.for(event()).can("draft:read")).toBe(false);
      authz.reset(e);
      expect(await initial.can("draft:read")).toBe(false);
      expect(times).toEqual([1, 2, 2, 2]);
    } finally {
      clock.mockRestore();
    }
  });

  it("coalesces overlapping reads and isolates pending work when access changes", async () => {
    const gate = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<void>();
    let calls = 0;
    const authz = requestAuthorization(catalog, {
      async subjectWithEvidence() {
        if (++calls === 1) {
          entered.resolve();
          await gate.promise;
          return { subject: 0, rules: [row] };
        }
        return { subject: 0, rules: [] };
      },
    });
    const e = event();
    const access = authz.for(e);
    const old = access.can("draft:read", target);
    const overlap = authz.for(e).could("draft:read", target.key);
    await entered.promise;
    authz.reset(e);
    expect(await access.can("draft:read", target)).toBe(false);
    gate.resolve();
    expect(await old).toBe(true);
    expect((await overlap)?.by).toBe(row);
    expect(await access.can("draft:read", target)).toBe(false);
    expect(calls).toBe(2);
  });

  it("keeps misses, denials, invalid evidence and application failures distinct", async () => {
    const grants = reader.issue({ subject: 0, rules: [] }, "draft:read");
    const failure = new Error("offline");
    let attempts = 0;
    const authz = requestAuthorization(catalog, {
      evidence() {
        if (++attempts === 1) throw failure;
        if (attempts === 2) return { grants: { ...grants, exp: 0 } };
        return { rules: [row], branches: [{ grants }] };
      },
    });
    const access = authz.for(event(), { subject: 0 });
    const check = () => access.can(["draft:share", "draft:read", "draft:share"]);
    await expect(check()).rejects.toBe(failure);
    await expect(check()).rejects.toMatchObject({ code: "ERR_AUTHZ_GRANTS_INACTIVE" });
    expect(await check()).toEqual([undefined, true, undefined]);
    const denied = requestAuthorization(catalog, { evidence: () => ({ grants }) });
    expect(await denied.for(event(), { subject: 0 }).can(["draft:read", "draft:share"])).toEqual([
      false,
      undefined,
    ]);
  });

  it("does not borrow another resolver or accept substitution of the subject or instant", async () => {
    const authz = requestAuthorization(catalog, { subject: () => 0 });
    expect(await authz.for(event()).subject()).toBe(0);
    // @ts-expect-error No evidence hook.
    expect(() => authz.for(event(), { subject: 0 })).toThrow(expect.objectContaining(invalid));
    expect(authz.for(event())).not.toHaveProperty("can");
    for (const result of [
      { subject: 1, rules: [] },
      { at: 1, rules: [] },
    ]) {
      // @ts-expect-error The reader binds subject and time.
      const bad = requestAuthorization(catalog, { evidence: () => result });
      await expect(bad.for(event(), { subject: 0 }).can("draft:read")).rejects.toMatchObject(
        invalid,
      );
    }
  });

  it("generates only explicit checks for a standalone evidence resolver", async () => {
    const config = defineUnauthConfig({
      authz: {
        catalog,
        resolve: {
          evidence(context) {
            // @ts-expect-error Explicit checks do not borrow the default session.
            expect(context.session).toBeUndefined();
            expect(context.query).not.toHaveProperty("event");
            expect(context.event.req).toBeInstanceOf(Request);
            return { rules: [row] };
          },
        },
      },
    });
    const authz: ServerFor<typeof config>["authz"] = requestAuthorization(
      catalog,
      config.authz.resolve,
    );
    const e = event();
    const access = authz.for(e, { subject: 0 });
    expect(await access.can("draft:read")).toBe(true);
    // @ts-expect-error No default resolver.
    expect(() => authz.for(e)).toThrow(expect.objectContaining(invalid));
    expect(access).not.toHaveProperty("subject");
  });

  it("does not give a joint resolver an implicit fallback when it refuses", async () => {
    const failure = new Error("unavailable");
    const subject = vi.fn(() => 0);
    const evidence = vi.fn(() => ({ rules: [row] }));
    const authz = requestAuthorization(catalog, {
      subject,
      evidence,
      subjectWithEvidence() {
        throw failure;
      },
    });
    await expect(authz.for(event()).can("draft:read")).rejects.toBe(failure);
    expect(subject).not.toHaveBeenCalled();
    expect(evidence).not.toHaveBeenCalled();
  });

  it("infers provider accounts, typed evidence queries and supported request capabilities", () => {
    const config = defineUnauthConfig({
      signIn: {
        providers: { github: true },
        account({ identity }) {
          return { user: { login: identity.profile.login } };
        },
      },
      session: { maxAge: 60 },
      authz: {
        catalog: { permissions: ["draft:read"] },
        resolve: {
          async subject({ session }) {
            const { user } = await session.require();
            expectTypeOf(user.login).toEqualTypeOf<string>();
            return user.login;
          },
          evidence({ query }) {
            expectTypeOf(query).toExtend<EvidenceQuery>();
            expectTypeOf(query.question.input).toEqualTypeOf<
              "draft:read" | readonly "draft:read"[]
            >();
            return { rules: [{ kind: "assign", subject: query.subject, value: "draft:read" }] };
          },
        },
      },
    });
    type Api = ServerFor<typeof config>["authz"];
    expectTypeOf<Api>().toHaveProperty("for");
    const check = (authz: Api) => authz.for(event()).can("draft:read");
    expectTypeOf(check).returns.toEqualTypeOf<Promise<boolean>>();
    const external = defineUnauthConfig({
      session: { external: { read: () => ({ user: 0 }) } },
      authz: {
        catalog,
        resolve: {
          async subjectWithEvidence({ session, query }) {
            // @ts-expect-error The joint resolver supplies the subject.
            expect(query.subject).toBeUndefined();
            const current = await session.read();
            expectTypeOf(current?.user).toEqualTypeOf<number | undefined>();
            return { subject: 0, rules: [] };
          },
        },
      },
    });
    expectTypeOf<ServerFor<typeof external>["authz"]>().toHaveProperty("for");
    defineUnauthConfig({
      session: { external: { create() {} } },
      authz: {
        catalog,
        resolve: {
          subject(ctx) {
            // @ts-expect-error Create-only owners cannot read a session.
            expect(ctx.session).toBeUndefined();
            return 0;
          },
        },
      },
    });
  });
});
