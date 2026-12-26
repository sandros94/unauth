import { describe, expect, expectTypeOf, it } from "vitest";
import { inspectConfig } from "../../src/nitro/_internal/config.ts";
import { defineUnauthConfig, type ServerFor } from "../../src/nitro/config.ts";
import { authorization } from "../../src/nitro/runtime/authorization.ts";
import { defineCatalog } from "../../src/z/catalog.ts";
import { createReader } from "../../src/z/decision.ts";
import type { CatalogData } from "../../src/z/types.ts";

const config = defineUnauthConfig({
  authz: {
    catalog: {
      permissions: ["draft:read", "draft:share"],
      implies: { "draft:share": ["draft:read"] },
      roles: { reviewer: ["draft:read"] },
      places: { "/": ["draft"] },
    },
  },
});

describe("Nitro catalog", () => {
  it("generates a reader without a session or running the application at build time", () => {
    const source = "export default defineUnauthConfig({ authz: { catalog: loadCatalog() } })";
    expect(inspectConfig(source, "app.ts")).toEqual({ authz: { resolve: false } });
    expectTypeOf<keyof ServerFor<typeof config>>().toEqualTypeOf<"authz">();
  });

  it.each(["", "...settings", "catalog, extra: true", "catalog, catalog"])(
    "rejects invalid authz fields: %s",
    (fields) => {
      const source = `export default defineUnauthConfig({ authz: { ${fields} } })`;
      expect(() => inspectConfig(source, "app.ts")).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    },
  );

  it("retains declared permissions and place levels across preparation, checks and grant issuance", () => {
    const authz: ServerFor<typeof config>["authz"] = authorization(config.authz.catalog);
    const target = authz.place({ draft: "12" });
    const question = authz.related(["draft:read", "draft:share"]);
    const row = {
      kind: "assign",
      subject: 1,
      value: "reviewer",
      place: target.key,
      id: 8,
    } as const;
    const evidence = { subject: 1, rules: [row] };
    const access = authz.with(evidence);

    expect(access.can(question, target)).toEqual([true, false]);
    expectTypeOf(access.could("draft:read", target).by).toEqualTypeOf<typeof row | undefined>();
    const grants = authz.issue(evidence, [{ permissions: "draft:read", target: target.key }]);
    const snapshot = authz.with({ subject: 1, grants });
    expectTypeOf(snapshot.can("draft:read", target)).toEqualTypeOf<boolean | undefined>();
    expect(snapshot.can(question, target)).toEqual([true, undefined]);

    const other = createReader(defineCatalog({ permissions: ["other:read"] }));
    const foreign = other.related("other:read");
    const unknown = expect.objectContaining({ code: "ERR_AUTHZ_PERMISSION_UNKNOWN" });
    const outside = expect.objectContaining({ code: "ERR_AUTHZ_PLACE_OUTSIDE" });
    // @ts-expect-error Only the declared root level is valid.
    expect(() => authz.place({ folder: "12" })).toThrow(outside);
    // @ts-expect-error Misspelled permission.
    expect(() => access.can("draft:shrae")).toThrow(unknown);
    // @ts-expect-error Every entry needs to belong to the catalog.
    expect(() => access.could(["draft:read", "draft:write"])).toThrow(unknown);
    // @ts-expect-error Preparing a permission elsewhere cannot introduce it here.
    expect(() => access.can(foreign)).toThrow(unknown);
    // @ts-expect-error Selection uses the same vocabulary as evaluation.
    expect(() => authz.related("draft:write")).toThrow(unknown);
    const coverage = [{ permissions: "draft:write", subtree: "/" }] as const;
    // @ts-expect-error Coverage cannot name an unknown permission.
    expect(() => authz.issue(evidence, coverage)).toThrow(unknown);
  });

  it("narrows dynamic input to declared concrete permissions only", () => {
    const authz = authorization(config.authz.catalog);
    const values: unknown[] = [
      null,
      1,
      "*",
      "*:read",
      "draft:*",
      "reviewer",
      "draft:edit",
      "draft:read",
    ];
    const valid = values.filter((value) => authz.isPermission(value));
    expectTypeOf(valid).toEqualTypeOf<("draft:read" | "draft:share")[]>();
    expect(valid).toEqual(["draft:read"]);
    expect(authz.with({ subject: 1, rules: [] }).can(valid)).toEqual([false]);
  });

  it("requires membership checks when a catalog has lost its literal names", () => {
    const data: CatalogData = config.authz.catalog;
    const authz = authorization(data);
    const access = authz.with({ subject: 1, rules: [] });
    const permissions: string[] = ["draft:read", "draft:shrae"];
    const checked = permissions.filter(authz.isPermission);

    expect(access.can(checked)).toEqual([false]);
    const unknown = expect.objectContaining({ code: "ERR_AUTHZ_PERMISSION_UNKNOWN" });
    // @ts-expect-error A broad catalog type must not admit unchecked spellings.
    expect(() => access.can("draft:shrae")).toThrow(unknown);
  });

  it("preserves managed, external and sign-in inference alongside a catalog", () => {
    const managed = defineUnauthConfig({
      signIn: {
        providers: { github: true },
        account(_event, identity) {
          return { user: { login: identity.profile.login } };
        },
      },
      session: {
        maxAge: 60,
        public({ user }) {
          return { login: user.login };
        },
      },
      authz: { catalog: { permissions: ["draft:read"] } },
    });
    const external = defineUnauthConfig({
      session: {
        external: {
          read() {
            return { user: 1 };
          },
        },
      },
      authz: { catalog: { permissions: ["draft:share"] } },
    });
    type Managed = ServerFor<typeof managed>;
    type External = ServerFor<typeof external>;
    expectTypeOf<Awaited<ReturnType<Managed["sessionRequire"]>>["user"]>().toEqualTypeOf<{
      login: string;
    }>();
    expectTypeOf<keyof External>().toEqualTypeOf<
      "session" | "sessionRead" | "sessionRequire" | "authz"
    >();
    expectTypeOf<Parameters<Managed["authz"]["related"]>[0]>().toEqualTypeOf<
      "draft:read" | readonly "draft:read"[]
    >();
    expectTypeOf<Parameters<External["authz"]["related"]>[0]>().toEqualTypeOf<
      "draft:share" | readonly "draft:share"[]
    >();
  });
});
