# Choose a place for a shared resource

A restaurant has three locations. Rome and Paris share a menu. New York has its own. Alice edits menus for Rome. **Can she change the shared menu without gaining access to New York's?**

Here the restaurant lets either team edit the shared menu for both locations. A change affects both. That's an application decision, not a consequence of two locations displaying the same menu.

```text
Places                       Assignments of menu:edit
/
└── restaurant=central
    ├── menu=X               Rome and Paris teams
    └── menu=Y               New York team
```

A _place_ determines which rules cover a target. A _link_ determines how someone receives assignments. Give the shared menu **one place** and assign both teams there. If you give the menu a different key under each location, a deny at one key won't protect the other.

## Build the target from trusted data

Run the snippets in order with `unauth/z`. The server already knows the menu's restaurant and the applicable teams. These checks add no storage reads, client requests or transferred bytes.

```ts
import { defineCatalog, place, read, type Rule } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["menu:edit"],
  places: { "/": ["restaurant"], "restaurant": ["menu"] },
});
const auth = read(catalog);
const edit = auth.related("menu:edit");

const restaurant = "central";
const parent = auth.place({ restaurant });
const shared = auth.place({ restaurant }, { menu: "X" });
const separate = auth.place({ restaurant }, { menu: "Y" });
const keys = shared.chain;
// ["/restaurant=central/menu=X", "/restaurant=central", "/"]

keys.includes(parent.key); // true
keys.includes(separate.key); // false
```

Supply **one level per argument**, in order from the root. With an inline catalog, TypeScript checks the named levels against their parents. The reader also checks the hierarchy at runtime. It can't tell whether a menu exists or belongs to the restaurant named in a request. Verify that association on the server.

You can also use a tagged template or a stored canonical key. The tag checks the types of interpolated identifiers, but TypeScript can't check the hierarchy in the literal text. Interpolate one whole raw value at a time. Both names and tags encode `"X/1"` as `X%2F1` within one segment. Don't pre-encode identifiers or build a key with ordinary string interpolation.

```ts
const menu = "X";
auth.place`/restaurant=${restaurant}/menu=${menu}`.key === shared.key; // true
auth.place("/restaurant=central/menu=X").key === shared.key; // true

place(catalog, { restaurant }, { menu }).key === shared.key; // true
place(catalog)`/restaurant=${restaurant}/menu=${menu}`.key === shared.key; // true
place(catalog, shared.key).key === shared.key; // true
```

A _prepared place_ has a canonical `key` and a `chain` of exact lookup keys, nearest first. The reader builds the chain when needed. Pass the original object to `can` or `could`. A reader using another catalog checks the key against its own hierarchy before using the chain. If you store or send the target, keep the key and prepare it again. A spread or JSON copy isn't a prepared place.

If you don't need places, omit them from rules and calls to `can`. Everything then applies at `/`. In JavaScript, `place: undefined` also means the root. `null` is invalid. If a lookup must find a specific menu, handle a missing result before building the rule or asking the question. Set `places: false` to reject non-root targets. Omitting `places` from the catalog allows any canonical key.

## Give each team access where it needs it

```ts
const teams: Rule[] = [
  { subject: "rome", kind: "assign", value: "menu:edit", place: shared.key },
  { subject: "paris", kind: "assign", value: "menu:edit", place: shared.key },
  { subject: "new-york", kind: "assign", value: "menu:edit", place: separate.key },
];
const alice = {
  subject: "alice",
  links: [["alice", "rome"]],
  rules: teams,
} as const;
const access = auth.with(alice);

access.can(edit, shared); // true
access.can(edit, separate); // false
```

This small example includes every team assignment so you can see both menus. Only Rome contributes to Alice. If you need to fetch rules for Alice, don't load every team. Select her applicable sources and restrictions, including any [denies outside her teams](./direct-memberships.md).

An assignment to Rome at `parent.key` would also reach New York's menu and every future menu under the restaurant. That might be right for restaurant managers. It isn't the policy for Rome.

## Pass the question and target to your application

`EvidenceQuery` describes what you need to check. `Evidence` holds the rules, links and branches you supply to the reader. Your application implements `getEvidence`. Here it requires a menu target and a session ID. The server already has a verified session with complete, sufficiently fresh evidence for both menus.

```ts
import type { Evidence, EvidenceQuery, PreparedPlace } from "unauth/z";

interface MenuQuery extends EvidenceQuery {
  sessionId: string;
  target: PreparedPlace;
}

const session = { id: "s1", evidence: alice };

function getEvidence({ subject, sessionId, at = Date.now() / 1000 }: MenuQuery): Evidence {
  if (sessionId !== session.id || subject !== session.evidence.subject) {
    throw new Error("This session doesn't belong to the requested subject.");
  }
  return { ...session.evidence, at };
}

const query = {
  subject: alice.subject,
  sessionId: session.id,
  question: edit,
  target: shared,
} satisfies MenuQuery;

const evidence = getEvidence(query);
auth.with(evidence).can(query.question, query.target); // true
```

If the session lacks evidence, use `query.question.values` and `query.target.chain` to [narrow the lookup](#select-for-the-target-not-its-entire-subtree). Send only the lookup keys you need, not the whole query. Serializing the question also builds its catalog projection. If you select memberships or rules by time, use the same `at` for selection and the returned evidence.

The base `EvidenceQuery` lets you omit `target` for the root. Use `satisfies` to check the query while keeping TypeScript's distinction between one permission and a list.

## Keep the original place of each rule

Suppose Alice also manages the restaurant. The restaurant wants her to stop editing through her restaurant-wide access, while keeping her specific menu assignments. It gives her a personal exclusion at the restaurant.

```ts
const manager: Rule = { subject: "alice", kind: "assign", value: "menu:edit", place: parent.key };
const exclude: Rule = { ...manager, kind: "exclude" };
const managing = auth.with({ ...alice, rules: [...teams, manager] });
const limited = auth.with({ ...alice, rules: [...teams, manager, exclude] });

managing.can(edit, separate); // true
limited.can(edit, separate); // false
limited.can(edit, shared); // true
```

The exclusion reaches assignments at the restaurant or above it, regardless of which team supplies them. Rome's assignment survives because it sits at the menu itself. A personal `deny` at the restaurant would block both. Moving the manager assignment to the menu while selecting evidence would incorrectly let it survive too.

## Repeat a level for nested folders

A file in a shared drive may sit under any number of folders. Use one argument per folder or supply a list of raw folder identifiers. The catalog must allow `folder` under itself.

```ts
const files = read(
  defineCatalog({
    permissions: ["file:read"],
    places: { "/": ["drive"], "drive": ["folder", "file"], "folder": ["folder", "file"] },
  }),
);
const drive = "main";
const folders = ["photos", "summer"];
const file = "beach.jpg";
const photo = files.place({ drive }, { folder: folders }, { file });

files.place`/drive=${drive}/folder=${folders}/file=${file}`.key === photo.key; // true
```

**An empty list contributes no segments.** Here that puts the file directly under the drive. If you need at least one folder, check that before preparing the target. A missing identifier isn't an empty list. Don't substitute `[]` for a failed lookup. If the file itself is optional, decide whether the request targets a folder or a file before choosing the permission and building its place.

## Select for the target, not its entire subtree

For one shared-menu edit, `keys` has three entries whether the restaurant has two menus or two million. Match those exact keys, including rules with an omitted place at the root, and the candidate values in `edit.values`. Include all three rule kinds. A textual prefix like `/restaurant=central` also matches `/restaurant=central-east`. It doesn't establish coverage.

For several menus, you can batch the lookup and retrieve a common restaurant rule once. Keep each permission paired with its target and applicable relationships. The example reuses `access` because Alice's team applies to both checks and the evidence covers both menus. If the relationships differ, [select the links for each target](./context-dependent-memberships.md). A batch of permissions in `can` uses one target.

The number of lookup keys grows with depth, not the number of siblings. Each key repeats its ancestors, so measure the bytes as well as the number of keys. The number of matching rules can still grow with the applicable subjects and assignments. The [Forge walkthrough](../../playgrounds/h3/README.md#forge-can-this-job-deploy-here) uses the covering keys to check one deployment without retrieving every project.
