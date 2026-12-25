import { describe, expect, expectTypeOf, it } from "vitest";

import {
  type OidcProfile,
  type ProfileContext,
  type OAuthProvider,
  defineOAuth2Provider,
  defineOidcProvider,
} from "../../../src/n/index.ts";

describe("oauth2 / oidc typing", () => {
  it("pins the profile type when no mapper is given", () => {
    const plain = defineOAuth2Provider({
      id: "p",
      clientId: "c",
      authorization: "https://idp.test/a",
      token: "https://idp.test/t",
      userinfo: "https://idp.test/u",
    });
    const generic = defineOidcProvider({ id: "idp", issuer: "https://idp.test", clientId: "c" });

    expectTypeOf(plain).toEqualTypeOf<OAuthProvider>();
    expectTypeOf(generic).toEqualTypeOf<OAuthProvider<OidcProfile>>();
  });

  it("takes the profile type from a mapper", () => {
    interface Custom {
      loginHint: string;
    }
    const custom = defineOAuth2Provider({
      id: "p",
      clientId: "c",
      authorization: "https://idp.test/a",
      token: "https://idp.test/t",
      profile: () => ({ subject: "1", profile: { loginHint: "x" } }),
    });

    expectTypeOf(custom).toEqualTypeOf<OAuthProvider<Custom>>();
    expect(custom.id).toBe("p");
  });

  it("infers destructured mapper inputs and their custom profiles", async () => {
    const oidc = defineOidcProvider({
      id: "employees",
      issuer: "https://idp.test",
      clientId: "c",
      profile({ claims }) {
        expectTypeOf(claims).toEqualTypeOf<ProfileContext["claims"]>();
        if (!claims) throw new Error("Missing ID token");
        return { subject: claims.sub, profile: { employeeId: claims.sub } };
      },
    });
    const oauth = defineOAuth2Provider({
      id: "partners",
      clientId: "c",
      authorization: "https://idp.test/a",
      token: "https://idp.test/t",
      userinfo: "https://idp.test/u",
      profile({ userinfo }) {
        expectTypeOf(userinfo).toEqualTypeOf<ProfileContext["userinfo"]>();
        if (typeof userinfo?.id !== "number") throw new Error("Missing partner ID");
        return { subject: String(userinfo.id), profile: { partnerId: userinfo.id } };
      },
    });

    expectTypeOf(oidc).toEqualTypeOf<OAuthProvider<{ employeeId: string }>>();
    expectTypeOf(oauth).toEqualTypeOf<OAuthProvider<{ partnerId: number }>>();

    const context: ProfileContext = {
      tokens: { access_token: "a", token_type: "Bearer", raw: {} },
      params: {},
      fetch,
    };
    const employee = await oidc.profile({
      ...context,
      claims: { iss: "https://idp.test", sub: "staff-1", aud: "c", exp: 2, iat: 1 },
    });
    const partner = await oauth.profile({ ...context, userinfo: { id: 2 } });

    expect(employee.profile).toEqual({ employeeId: "staff-1" });
    expect(partner.profile).toEqual({ partnerId: 2 });
  });

  it("maps OIDC claims merged with userinfo into OidcProfile", async () => {
    const provider = defineOidcProvider({ id: "idp", issuer: "https://idp.test", clientId: "c" });
    const identity = await provider.profile({
      tokens: { access_token: "a", token_type: "Bearer", raw: {} },
      claims: { iss: "https://idp.test", sub: "u1", aud: "c", exp: 2, iat: 1, email: "a@b.c" },
      userinfo: { sub: "u1", name: "Ada", email_verified: "true" },
      params: {},
      fetch,
    });

    expect(identity).toMatchObject({
      subject: "u1",
      name: "Ada",
      email: "a@b.c",
      emailVerified: true,
    });
    expect(identity.profile.sub).toBe("u1");
  });
});
