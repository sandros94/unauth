import { parseSync } from "rolldown/experimental";
import { configError } from "../../_internal/shared.ts";
import { presetFactories } from "../providers.ts";

export type SessionPlan = { opaque: boolean } | { external: ("read" | "create" | "replace")[] };

export interface ConfigPlan {
  authz?: { resolve: boolean; public?: true };
  session?: SessionPlan;
  signIn?: { providers: string[]; account: boolean };
}

type Program = ReturnType<typeof parseSync>["program"];
export interface CatalogSource {
  filename: string;
  program: Program;
  value: Extract<Program["body"][number], { type: "ExpressionStatement" }>["expression"];
}

/** Inspect declarations without executing the application's server code. */
export function inspectConfig(
  source: string,
  filename: string,
  options?: { onCatalog(source: CatalogSource): void },
): ConfigPlan {
  const { program, errors } = parseSync(filename, source);
  function invalid(message: string): never {
    throw configError(`${filename}: ${message}`, { prefix: "[unauth/nitro]" });
  }
  if (errors.length) invalid(errors.map((error) => error.message).join("\n"));
  const expression = program.body.find(
    (node) => node.type === "ExportDefaultDeclaration",
  )?.declaration;
  if (expression?.type !== "CallExpression" || expression.arguments.length !== 1)
    return invalid("Export default defineUnauthConfig({ ... }).");
  const { callee } = expression;
  const factory =
    callee.type === "CallExpression" && !callee.arguments.length ? callee.callee : callee;
  if (factory.type !== "Identifier" || factory.name !== "defineUnauthConfig")
    return invalid(
      "Export default defineUnauthConfig({ ... }) or defineUnauthConfig<User, Data>()({ ... }).",
    );
  type Argument = (typeof expression.arguments)[number];
  function fields(value: Argument | undefined, section: string) {
    if (value?.type !== "ObjectExpression")
      return invalid(`Use a named object literal for ${section}.`);
    const result = new Map<string, Argument>();
    for (const entry of value.properties) {
      if (entry.type !== "Property" || entry.computed || entry.kind !== "init")
        return invalid(`Use named fields without spreads or accessors in ${section}.`);
      const name =
        entry.key.type === "Identifier"
          ? entry.key.name
          : entry.key.type === "Literal"
            ? entry.key.value
            : undefined;
      if (typeof name !== "string" || result.has(name) || name === "__proto__")
        return invalid(`Expected unique named fields in ${section}.`);
      result.set(name, entry.value);
    }
    return result;
  }
  const root = fields(expression.arguments[0], "the configuration");
  if (!root.size) invalid("Configure signIn, session or authz.");
  for (const name of root.keys())
    if (!["session", "signIn", "authz"].includes(name)) invalid(`Unknown section "${name}".`);
  const plan: ConfigPlan = {};
  if (root.has("authz")) {
    const authz = fields(root.get("authz"), "authz");
    const value = authz.get("catalog");
    if (!value || value.type === "SpreadElement")
      return invalid("Declare permissions in authz.catalog.");
    options?.onCatalog({ filename, program, value });
    for (const name of authz.keys())
      if (!["catalog", "resolve", "public"].includes(name))
        invalid(`Unknown authz field "${name}".`);
    if (authz.has("resolve")) {
      const hooks = fields(authz.get("resolve"), "authz.resolve");
      if (!hooks.size) invalid("Provide at least one authz.resolve hook.");
      for (const name of hooks.keys())
        if (!["subject", "evidence", "subjectWithEvidence"].includes(name))
          invalid(`Unknown authz.resolve hook "${name}".`);
    }
    plan.authz = { resolve: authz.has("resolve"), ...(authz.has("public") && { public: true }) };
  }
  if (root.has("session")) plan.session = sessionPlan();
  if (root.has("signIn")) {
    const signIn = fields(root.get("signIn"), "signIn");
    const registrations = fields(signIn.get("providers"), "signIn.providers");
    for (const [name, value] of registrations) {
      if (
        value.type === "Literal" &&
        !(value.value === true && Object.hasOwn(presetFactories, name))
      )
        invalid(`Provide a concrete provider for "${name}" or use true for a built-in preset.`);
    }
    plan.signIn = providerPlan([...registrations.keys()], {
      signIn,
      session: plan.session,
      invalid,
    });
  }
  return plan;

  function sessionPlan(): SessionPlan {
    const session = fields(root.get("session"), "session");
    if (session.has("external")) {
      if (session.size !== 1)
        invalid("Don't combine session.external with managed session settings.");
      const owner = fields(session.get("external"), "session.external");
      const external = (["read", "create", "replace"] as const).filter((name) => owner.has(name));
      if (owner.size !== external.length)
        invalid("Use only read, create or replace in session.external.");
      if (!owner.has("read") && (!owner.has("create") || owner.has("replace")))
        invalid("Provide external.read for replacement or external.create for sign-in.");
      return { external };
    }
    for (const name of session.keys()) {
      if (!["maxAge", "token", "name", "cookie", "store", "beforeReplace", "public"].includes(name))
        invalid(`Unknown session field "${name}". Set renewal under session.token.rolling.`);
    }
    if (!session.has("maxAge")) invalid("Provide session.maxAge for a managed session.");
    if (session.has("store") && session.has("beforeReplace"))
      invalid("Coordinate opaque replacement in the store, not beforeReplace.");
    return { opaque: session.has("store") };
  }
}

function providerPlan(
  providers: string[],
  input: {
    signIn: Map<string, unknown>;
    session?: SessionPlan;
    invalid: (message: string) => never;
  },
) {
  const { signIn, session, invalid } = input;
  for (const name of signIn.keys())
    if (
      ![
        "origin",
        "redirect",
        "fetch",
        "providers",
        "account",
        "onSuccess",
        "link",
        "reauthenticate",
      ].includes(name)
    )
      invalid(`Unknown signIn field "${name}".`);
  if (!providers.length) invalid("Register at least one sign-in provider.");
  for (const name of providers) {
    if (!/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(name) || Object.hasOwn(Object.prototype, name))
      invalid(`Invalid provider route name "${name}".`);
  }
  const account = signIn.has("account");
  if (account === signIn.has("onSuccess"))
    invalid("Use either signIn.account or signIn.onSuccess.");
  if (account && !session) invalid("Configure a session to receive the account.");
  if (!account && (signIn.has("link") || signIn.has("reauthenticate")))
    invalid("Session-bound operations require signIn.account.");
  if (session && "external" in session && account) {
    const { external } = session;
    if (!external.includes("create")) invalid("Provide session.external.create for sign-in.");
    if (signIn.has("link") && !external.includes("read"))
      invalid("Provide session.external.read for linking.");
    if (signIn.has("reauthenticate") && !external.includes("replace"))
      invalid("Provide session.external.replace for reauthentication.");
  }
  return { providers, account };
}
