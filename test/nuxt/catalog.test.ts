import { expect, it } from "vitest";
import { inspectConfig, type CatalogSource } from "../../src/nitro/_internal/config.ts";
import { authorization } from "../../src/nitro/runtime/authorization.ts";
import { requestAuthorization } from "../../src/nitro/runtime/request.ts";
import { staticCatalog } from "../../src/nuxt/_internal/catalog.ts";

function publish(catalog: string, declarations = "") {
  const source = `${declarations}\nexport default defineUnauthConfig({ authz: { catalog: ${catalog} } })`;
  let input: CatalogSource | undefined;
  inspectConfig(source, "unauth.config.ts", {
    onCatalog(value) {
      input = value;
    },
  });
  if (!input) throw new Error("Missing catalog");
  return staticCatalog(input);
}

it("publishes complete declarations but never evaluates server code or copies application fields", async () => {
  const { json } = await publish(
    "data",
    `
    import { secret } from './not-an-actual-module';
    const permissions = ['file:read', 'file:edit'] as const;
    const data = {
      permissions: [...permissions, 'file:share'],
      implies: { 'file:share': ['file:read','file:edit'], 'file:edit': ['file:read'] },
      roles: { viewer: ['file:read'], writer: ['viewer','file:edit'], empty: [], ['__proto__']: ['file:*'] },
      places: { '/': ['folder'], folder: ['folder'] },
      notes: secret(), toJSON() { throw new Error('private') },
    } as const satisfies CatalogData;
    throw new Error('never execute');`,
  );
  expect(JSON.parse(json)).toStrictEqual({
    permissions: ["file:read", "file:edit", "file:share"],
    implies: { "file:share": ["file:read", "file:edit"], "file:edit": ["file:read"] },
    roles: {
      viewer: ["file:read"],
      writer: ["viewer", "file:edit"],
      empty: [],
      ["__proto__"]: ["file:*"],
    },
    places: { "/": ["folder"], "folder": ["folder"] },
  });
});

it.each([
  "makeCatalog()",
  "{ permissions: process.env.PERMISSIONS }",
  "{ roles: {} }",
  "{ get permissions() { return [] } }",
  "{ permissions: cyclic }",
  "{ permissions: ['file:read'], [key]: [] }",
])("rejects a non-static or incomplete public catalog: %s", async (value) => {
  await expect(publish(value, "const cyclic = cyclic")).rejects.toMatchObject({
    code: "ERR_UNAUTH_CONFIG_INVALID",
  });
});

it("checks the catalog against the authorization model before publication", async () => {
  await expect(
    publish("{permissions:['file:read'],roles:{reader:['missing']}}"),
  ).rejects.toMatchObject({ code: "ERR_AUTHZ_CATALOG_INVALID" });
});

it("refuses runtime changes to a published role in both server readers", async () => {
  const { json } = await publish(
    "{permissions:['file:read'],roles:{reader:['file:read']},places:false}",
  );
  const data = { permissions: ["file:read"], roles: { reader: [] }, places: false } as const;
  const mismatch = expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" });
  expect(() => authorization(data, json)).toThrow(mismatch);
  expect(() => requestAuthorization(data, { subject: () => 0 }, undefined, json)).toThrow(mismatch);
  expect(authorization(data).isPermission("file:read")).toBe(true);
});
