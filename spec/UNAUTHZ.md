# UnAuthZ: A Model for Place-Scoped Authorization

Status: working draft, not yet versioned. Author: Sandro Circi. Licensed under the MIT licence.

The simplest policy needs only permissions and rules. Policy composition, nested subject relationships, implications, catalog roles, places and grants are optional. The representation of grants and their time coverage remain under review.

## Abstract

UnAuthZ is a model that grounds authorization implementations of any size, from a flat set of roles in one application to multi-tenant platforms that share resources with guests. It defines how rules, links and branches answer "may this subject do this, here, now", and how grants let a reader answer questions without retrieving the application's statements again. It addresses two parties, an engine that computes and the application that decides, and says what each must do and nothing of how. Who may write a statement is the application's decision, made with the questions the model answers.

## 1. Introduction

This document specifies the UnAuthZ model. It defines how an application expresses its statements as rules, links and branches ([Section 3](#3-terminology)), the catalog of permissions they draw from ([Section 5](#5-catalog)), the places they apply to ([Section 6](#6-place)), how they answer a question ([Section 7](#7-decision-making)), how grants carry the information needed to answer questions ([Section 8](#8-grants)), what an engine must be handed to answer ([Section 9](#9-what-an-engine-is-handed)), and what the model leaves to the application when statements change ([Section 10](#10-changing-statements)). [Section 4](#4-invariants) lists what the model guarantees. [Section 11](#11-errors) names the refusals. [Section 12](#12-limitations) says what the model does not do, and [Section 13](#13-security-considerations) what an application must do for the guarantees to hold. [Appendix A](#appendix-a-scenarios) gives scenarios with the answers the model requires.

```text
Catalog
  │
  └── Defines the authorization vocabulary
             │
             ▼
         Statements (application storage)
             │
             ▼
    Rules, links and branches ───→ Grants (optional transport)
             │                         │
             └────────────┬────────────┘
                          ▼
                       Evidence
                          │
                          ▼
                       Decision
```

The catalog defines the vocabulary. The application keeps **statements** in whatever form suits its store. To ask a question directly, it supplies the relevant **rules** and, when needed, **links** and **branches**. It can also issue **grants** from that information for another reader to use. These are two forms of **evidence** for the same decision. Grants carry authorization information, not precomputed answers.

In the simplest case, one person has one rule assigning `post:write`. With no implications or other rules, that person may exercise `post:write` and no other permission.

An application can combine independent policies to answer the same question. For example, a tenant's editors and the platform's support team both use `event:edit` at the same event. The tenant can suspend its editors without disabling Support. A restriction on the combination can suspend both. The engine makes one decision ([Section 7](#7-decision-making)).

The application chooses the evidence for each question. For example, one application makes these choices for Alice:

```text
/org=acme/area=general   View the welcome page   → grants
/org=acme/drive=company  Open a shared folder     → statements
/org=acme/area=admin     Change a member's access → statements
```

The welcome page needs little evidence and the application can tolerate a delay after access changes. The drive can have more individual shares than the application wants to carry in a session. It reads only the statements relevant to the requested folder. Changing a member's access may need very little evidence, but the application wants to know about a recent revocation before it lets Alice proceed.

These are choices about **size** and **freshness**, not rules attached to particular places. The application can choose statements even where grants cover the question. A question outside the places covered by the grants is not a denial.

The model does not define how statements are kept, who may write them, how grants are transported, or any programming interface. Those belong to the application.

Start with the question. Before reading anyone's statements, the catalog tells us which permissions can matter and the target tells us where to look. Each concrete permission has four spellings to look up, its own and the three wildcards that include it. The catalog also gives the names of roles that can contribute or restrict those permissions. These are lookup rules, not a bound on the cost of searching an unindexed list.

A rule may start or end without a write. A question uses one time for every rule. [Section 8](#8-grants) distinguishes what the issuer knew from what a reader can determine later.

## 2. Conventions and notation

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [BCP 14](https://www.rfc-editor.org/info/bcp14) [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

Place keys, permissions and role entries are given in ABNF [RFC5234] in [Appendix C](#appendix-c-abnf). The proposal in [Section 8.4](#84-the-grants-object) uses a JSON object [RFC8259] for grants. Procedures are given in the pseudocode notation of [Appendix B](#appendix-b-pseudocode-notation). Examples are JSON or plain prose, they are illustrative and never normative.

Every time in this document, the start or end of a rule, the time grants are issued, the time of a question or of a read, is a `NumericDate` as [RFC7519] defines it: a number of seconds since 1970-01-01T00:00:00Z, ignoring leap seconds, which need not be whole. Two times compare as numbers: one is **earlier** than another when its number is smaller, and **later** when it is greater. **From** a time **on** means at that time and at every later one. The **time of issue** of grants is the time they were issued at, and **at issue** means at that time.

## 3. Terminology

This document addresses two parties. An **engine** is software that computes according to this document: it resolves roles, answers questions, and issues and reads grants. An engine keeps no statements and performs no input or output. The **application** is the software using an engine: it defines the catalog, keeps the statements, reads for each subject the statements that apply to it, chooses where grants are carried, and decides who may write what.

**Statements** are the application's own representation of authorization information. Its **store** is wherever it keeps them. This document requires no storage layout or one-to-one correspondence between stored records and rules. The application is responsible for expressing the information it selects in the terms below ([Section 9](#9-what-an-engine-is-handed)). Everything this document leaves to the application is outside the model.

A **permission** is one action on one kind of resource, written `resource:action`, for example `event:manage`. A permission says what, it never says where. The character `*` is a **wildcard**: in place of the resource, the action or both, it stands for every value the catalog has there. [Section 5](#5-catalog) defines how wildcards resolve and where they are legal.

A **catalog** declares the permissions the application recognises. It MAY also declare implications between permissions, roles and the structure of places ([Section 5](#5-catalog)). An **implication** gives another way to obtain a permission. It does not impose a prerequisite on the permission that gives it ([Section 5.1](#51-implications)). The application decides which permissions an operation requires. The engine infers nothing from their names.

A **place** is where a rule applies: a position in a path that starts at the single, unnamed **root** and continues through typed **segments**. A segment pairs a **level**, a kind of place the application declared such as `org` or `unit`, with a value the application assigns to name which org, which unit, and that the model compares only for equality. The **structure** is the catalog's declaration of the levels and of which level may sit under the root and under which other level. A key **fits** a declared structure when the level of each of its segments is declared and may sit under the level before it. The **key** is the string form of a place, for example `/org=org-1/unit=u7`, the root's key is `/`. One place **covers** another when a rule placed at the first applies at the second, and is **wider** than it when it covers it and is not the same place. The **chain** of a place is the ordered list of the places covering it, from the place itself up to the root. [Section 6](#6-place) defines the structure, the key syntax and how coverage is computed. An application whose things need no separation has only the root and writes no place.

A **subject** is a non-empty string identifying whom or what a rule is about or a question is asked for. The application chooses what each identifier represents and which rules and relationships apply to a question. The engine compares identifiers for equality. It does not interpret their spelling or infer relationships between them ([Section 7](#7-decision-making)).

An engine MAY accept integers from `-9007199254740991` through `9007199254740991` as shorthand for subject strings. If it does, it MUST expand the shorthand wherever it reads a subject, including questions, rules and both ends of links. The expansion uses decimal digits without leading zeros, with a minus sign only for negative values. Zero, including negative zero, means `"0"`. The engine MUST refuse any other numeric subject as malformed. Strings never undergo numeric conversion. For example, `42` and `"42"` name the same subject, but `"042"` names another.

A **policy** determines what a subject may do from rules and the relationships through which they apply. Rules supplied together without further distinctions form one policy. A policy is not a catalog, a place or a required data object.

A **branch** is a policy within a combination. Each branch can have rules, links and further branches of its own. A restriction in the combination governs all its branches. A restriction inside a branch does not govern its siblings or the enclosing policy's own contributions. A restriction in the enclosing policy has broader reach. An assignment there has no higher rank.

A **link** is a directed contributing relationship from one subject to another. A link from Sam to Editorial means Sam can receive contributions from Editorial. The application establishes which links apply. A link alone grants nothing.

A **route** is a finite sequence of subjects connected by links. It starts with the subject of the question and ends with the subject of the assignment. A direct personal assignment needs only the subject itself. A **contribution** is an assignment applied through one such route in its policy. Its **permission paths** describe what it can give, starting with a directly assigned permission and following zero or more implications. A route connects subjects. A permission path connects permissions.

A **rule** is an assertion about one subject at one place. Its defined members are `{ kind, subject, value, place?, notBefore?, expiresAt? }`. The `kind` determines what the rule does:

- `assign` contributes the permissions selected by `value` and the implication paths they give.
- `deny` blocks matching paths from every source in its policy at the place and below it. No assignment in that policy overrides it.
- `exclude` blocks matching paths in its policy on routes through its `subject`, including either end of the route. It reaches assignments at its own place or a wider place. A narrower assignment can restore access ([Section 7](#7-decision-making)).

For all three kinds, `value` is a concrete permission, a wildcard pattern or a catalog role name. An absent `place` means the root. When present it is the text of a key ([Section 6](#6-place)). Nothing else stands for the root.

A rule is **live** at time `t` when `notBefore` is absent or `notBefore ≤ t`, and `expiresAt` is absent or `t < expiresAt`. It has **ended** from `expiresAt` on. A rule outside its interval has no effect. Rules with the same kind, subject, value and place apply independently, even when their intervals overlap. The application decides which statements to retain ([Section 10](#10-changing-statements)).

A **role** is a named list of **entries** declared under `roles` in the catalog. An entry includes a permission, a wildcard pattern or another role. A leading `-` subtracts what the entry selects. The same role can be assigned at many places. Roles have no permission of their own. A question names a concrete permission, never a role. [Section 7.1](#71-role-resolution) defines how roles compose.

**Evidence** is what the application supplies to answer a question about a subject. It can present information from statements directly as rules, links and branches, or supply grants issued from that information. Both forms MUST preserve the authorization meaning of the supplied rules, routes and policy composition for covered questions. They need not have the same structure. Selecting only the statements a question needs does not make them a different kind of evidence ([Section 9](#9-what-an-engine-is-handed)).

A **question** asks whether the subject has one permission at one **target** place at one **time**. A rule **relates to** the permission asked when it gives or restricts a possible starting or intermediate permission or the asked permission itself, before other rules are considered ([Section 7](#7-decision-making)). A **decision** says allowed or denied and identifies a deciding rule when there is one ([Section 7](#7-decision-making)).

A subject's **grants** are a representation for transport. They carry authorization information derived solely from the statements supplied at issue. A reader interprets that information under its catalog, just as it would interpret the original rules, links and branches. A reader uses the grants without retrieving the statements. Grants have no `subject` field. The application binds them to the subject, for example by keeping them in that subject's session. The proposal in [Section 8](#8-grants) calls the places grants speak for their **bases**. A target under no base is **not covered**. In that proposal several grants of one subject read together are **sets**.

### 3.1. What an engine computes

An engine offers the operations below. Each takes everything it needs as input, reads no store, and either answers or refuses with a reason of [Section 11](#11-errors). [Section 9](#9-what-an-engine-is-handed) says what each must be handed for its answer to be right. This document names them and fixes no programming interface.

- **Load a catalog**: check its declarations ([Section 5](#5-catalog)).
- **Check and build keys**: say whether a key is canonical and fits the structure, build the key of a place under another from a level and a value, give the chain of a key, and say whether one key covers another ([Section 6](#6-place)).
- **Resolve a role** to its direct contributions and their surviving paths ([Section 7.1](#71-role-resolution)).
- **Say what a question needs** from the vocabulary and place structure: the values that relate to its permission and the keys on the chain of its target. The application supplies the applicable relationships ([Section 7](#7-decision-making), [Section 9](#9-what-an-engine-is-handed)).
- **Answer a question** from evidence: rules, links and branches selected from statements ([Section 7](#7-decision-making)) or grants ([Section 8.3](#83-reading)).
- **Issue grants** from the rules, links and branches the application supplies from its statements ([Section 8.2](#82-issuing)).
- **Read grants** to answer a question without retrieving statements again ([Section 8](#8-grants)).
- **Validate grants**: check a whole object against its form, where the application receives one ([Section 8.4](#84-the-grants-object)).
- **Validate a rule** against the catalog before the application stores it ([Section 10](#10-changing-statements)).

## 4. Invariants

What the model guarantees, in one place. Each row is a consequence of the sections named with it, which hold the rules and the procedures and cite a row by its identifier where they state it. Every row is about what an engine computes from what it is handed. None is about what an application writes, or about what it leaves out of what it hands over ([Section 9](#9-what-an-engine-is-handed), [Section 10](#10-changing-statements)).

Canonical forms. Permissions and place keys each have exactly one text form, defined in this document. That form is the only one an engine reads or writes. Any other representation that a store, an application or a carrier uses, a column layout, a numeric id, a compressed token, MUST round-trip to the canonical form without loss, so that two things are equal exactly when their canonical forms are equal ([Section 6](#6-place)). A time is a number and is compared as one ([Section 2](#2-conventions-and-notation)).

**Application claims.** An application MAY add members of its own to objects with named fields, including catalogs, rules, branches and grants. An engine MUST ignore those members when validating the model's fields, computing fingerprints and answering questions. They cannot replace a required field or change a defined field's meaning. This does not turn keys in a map into claims: every key in `roles`, for example, names a role. The application decides how to interpret and carry its claims.

What an engine guarantees ([Section 7](#7-decision-making), [Section 5.1](#51-implications), [Section 7.1](#71-role-resolution), [Section 8](#8-grants)):

| Id | Guarantee |
| --- | --- |
| G1 | Nothing stated means denied. |
| G2 | An applicable live deny of the asked permission at a place covering the target rules out every contribution in its policy, including those from narrower places. A deny on the whole combination rules out every branch. |
| G3 | For each contribution it reaches, a deny or exclusion blocks exactly the permission paths containing a permission it matches, including either endpoint. A path that stops before that permission or goes around it survives that restriction. Each declared arrow counts, even when an indirect path connects the same permissions. |
| G4 | Assignments only add. Within its policy, an applicable exclusion reaches a contribution exactly when its `subject` occurs on the contribution's route and the assignment is at the same or a wider place (G7). |
| G5 | Rules at places not covering the target, and rules that do not relate to the permission asked, never influence the answer. |
| G6 | For the same catalog, question, applicable rules, routes and policy composition, whether the answer is allowed or denied does not depend on input order. A question has one time, fixed when it is asked. |
| G7 | Assignments add up along the chain. For a restriction that covers the target, only an exclusion compares its place with the assignment's original place. Passing through a relationship does not move the assignment. |
| G8 | Grants derive authorization only from the supplied statements. Under the same catalog and at the time of issue, they answer covered questions as those statements do. How to express coverage and how to handle scheduled starts on later reads are under review ([Section 8](#8-grants)). |
| G9 | An engine MUST refuse an unresolved role reference it encounters. A declared role that contributes nothing is valid. An absent definition is not an empty role. |
| G10 | A combination allows exactly when some contribution has a path to the requested permission that survives the restrictions in its own policy and every enclosing combination. Independent branches neither override nor restrict one another. |

## 5. Catalog

The catalog is the vocabulary an engine holds without a store. It declares the permissions the application recognises and any implications, roles and structure of places the application defines ([Section 6](#6-place)). An application defines it in code or loads it as data ([Section 5.2](#52-catalog-data-and-fingerprint)), and an engine reads it as it was given. Nothing in a catalog is asked of a store.

A resource, an action and a level of the structure ([Section 6](#6-place)) are each one **word**: a lowercase ASCII letter followed by any number of lowercase letters, digits, `-` or `_`, as [Appendix C](#appendix-c-abnf) gives it. A role name has a form of its own ([Section 7.1](#71-role-resolution)). A permission is a resource and an action joined by `:`. This spelling is the canonical form of [Section 4](#4-invariants), compared byte by byte, and there is no other: `Report:read` is not a permission in another form, it is refused. An application whose vocabulary is spelled otherwise maps it onto words where it defines the catalog.

A permission not in the catalog is **unknown**. An engine MUST refuse an unknown permission in the catalog itself, in a question, and in a rule it is asked to validate ([Section 10](#10-changing-statements)). When answering a question, an engine treats a rule naming an unknown permission as **inert**: it gives, removes or blocks nothing. The same holds for unknown permissions in grants ([Section 8.3](#83-reading)). An unresolved role reference is different (G9). The application decides whether to rewrite or remove such a rule.

This document reserves no name. No permission, no role and no subject means anything the application did not say, and none stands above a deny or an exclusion ([Section 12](#12-limitations)).

The wildcard `*` MAY stand for the resource (`*:read`), for the action (`event:*`) or for both. The wildcard for every permission is written `*`. `*:*` is not a spelling of it, and an engine MUST refuse it. A wildcard resolves, at the time of the check, to every permission the catalog declares that matches it: `*:read` is every declared permission whose action is `read`, not every resource crossed with `read`. A catalog that grows is therefore covered without a new write. A wildcard that matches no declared permission is unknown, as a permission not in the catalog is. Wildcards are legal in rules and in role entries, never in a question or in an implication. No other pattern is recognised.

An engine MUST refuse a catalog that declares the same permission twice, a resource, an action or a level that is not a word, a role under a name that is not a role name, an implication whose permissions are not both concrete and declared, a cycle of implications, a structure that declares no level, which `false` says, or in which a level sits under a level that itself sits nowhere, or a role that breaks a rule of [Section 7.1](#71-role-resolution). A refused catalog defines nothing: an engine has a catalog or has none.

An application MAY [compare catalog declarations](#52-catalog-data-and-fingerprint). Neither a rule nor a decision on statements needs a fingerprint. Whether grants should carry one is open.

### 5.1. Implications

Each declaration `r:abc → r:jkl` gives a direct path from one concrete permission to another. Both MUST be declared in the catalog. A path starts at a permission given directly and follows zero or more declared arrows. A path with no arrows gives the starting permission itself. Implications compose along a path. They do not say what an operation does or which other operations it requires.

A deny or exclusion that applies to a contribution blocks each path containing a permission it matches, including either endpoint ([Section 7](#7-decision-making)). A path that avoids those permissions still gives its destination (G3). The engine MUST preserve the distinction between declared arrows and indirect paths. It MUST NOT invent a direct arrow from an indirect path or discard a declared arrow because an indirect path connects the same permissions.

For example, give only `r:abc` and restrict `r:jkl` at the same place for the same subject. The results are the same for a deny and an exclusion here.

| Declared implications               | `r:abc` | `r:jkl` | `r:xyz` |
| ----------------------------------- | ------- | ------- | ------- |
| `r:abc → r:jkl → r:xyz`             | Allowed | Denied  | Denied  |
| The same chain plus `r:abc → r:xyz` | Allowed | Denied  | Allowed |

In the first case, giving `r:xyz` separately also makes it available. That rule gives it directly, even if the rule giving `r:abc` ends. In the second case the direct arrow still depends on the rule giving `r:abc`.

If `r:abc` directly implies both `r:jkl` and `r:xyz`, restricting both leaves `r:abc` available. In contrast, the role `alpha = ["r:jkl", "r:xyz"]` contributes nothing under those restrictions. The application cannot ask for `alpha` as a permission.

### 5.2. Catalog data and fingerprint

A catalog is plain data, so that an engine in any language loads the same one. It is one JSON object [RFC8259] with the following defined members ([Section 4](#4-invariants)):

- `permissions`: the declared permissions, a list of strings.
- `implies`: an object that maps a permission to the list of permissions it implies directly.
- `roles`: an object that maps each role name to its list of entries.
- `places`: the structure ([Section 6](#6-place)), or `false` for an application that has no places. The structure is an object that maps a parent to the list of levels that may sit directly under it. The parent is a level, `/` for the root, or `*` for the root and every level.

A member with nothing to declare is absent, at every depth: a permission that implies nothing has no member in `implies`. A role with no entries remains declared ([Section 7.1](#71-role-resolution)), so it is kept with an empty list. An engine handed `permissions`, `implies` or `roles` with nothing in it, a declared permission mapped to an empty list in `implies`, or a parent mapped to an empty list in a structure that declares levels elsewhere, reads it as absent: the catalog has the same declarations and the same content hashes. A structure that declares no level is refused ([Section 5](#5-catalog)). A catalog that declares no permission is valid, and every question asked under it is refused as naming an unknown permission. `places` is the one member whose absence has a meaning of its own: the catalog then says nothing about places, and keys are checked against the grammar alone ([Section 6](#6-place)). How an application writes its catalog in code is its own affair, as long as it converts to this object.

**Comparing declarations.** A fingerprint compares the declarations above, not their consequences. It MUST preserve explicit implications, including shortcuts ([Section 5.1](#51-implications)), and distinguish an empty role from an absent one. List order and repeated entries in a valid catalog do not matter. Matching fingerprints do not establish that the applicable statements or a particular answer are unchanged. A change to an unrelated declaration can change a fingerprint without changing that answer.

The application decides how to handle a change. If it selected rules under one catalog and asks a question under another, the selection MUST still be sufficient under the second catalog ([Section 9](#9-what-an-engine-is-handed)). For example, adding a permission to a previously empty role can make a deny naming that role relevant. Recomputing the question does not recover an omitted rule.

**Earlier grants proposal only.** The remaining paragraphs describe the fingerprint format assumed by [Section 8.3](#83-reading). They do not prescribe a revision, encoding or comparison for applications that compare catalogs independently of grants.

The proposed **fingerprint** carries a revision prefix and two content **segments**. Only the segments compare declarations. There are two because grants lean on the two parts of a catalog differently ([Section 8.3](#83-reading)). The first segment is computed over `permissions`, `implies` and `places`. The second is computed over `roles`. A segment is equal for two catalogs that declare the same things in its members and, short of a collision of the hash, different otherwise. Each is computed the way the thumbprint of a key is [RFC7638]:

1. Take the object above with the members of the segment and no others. Sort every list and keep each value once. Sort the members of every object by name. Both sorts compare strings by the value of their bytes, never by the collation of a language. A catalog that declares nothing in those members gives the empty object.
2. Write it as JSON with no whitespace. No string needs an escape, since every name and every value is made of the characters [Appendix C](#appendix-c-abnf) allows in a word, a pattern or a role entry, and of `/`.
3. Hash the octets of that text with SHA-256 [RFC6234].
4. Keep the first 8 octets of the hash and write them in the URL-safe base64 alphabet without padding [RFC4648], which gives 11 characters.

Write `revision.vocabulary.roles`, 36 ASCII characters. The prefix is the application-supplied catalog revision in whole milliseconds since the Unix epoch, written as 12 lowercase hexadecimal digits, padded on the left with zeros. An engine MUST refuse an out-of-range or fractional revision. `000000000000` means unspecified and is the default. Neither loading the catalog nor issuing grants advances the revision. It is not the time of issue, an expiry, a guarantee of freshness or proof that two issuers agree on a history.

A segment detects accidental changes between trusted catalogs. It authenticates nothing. For two distinct inputs to one segment, assuming uniform independent hash outputs, the probability of a collision is 1 in 2^64. That is a per-pair estimate, not a bound for a history of many revisions. Applications MUST NOT use a matching fingerprint to establish trust ([Section 13](#13-security-considerations)).

A later revision of this document that changes this computation raises the format revision of grants ([Section 8.4](#84-the-grants-object)).

## 6. Place

A place says where a rule applies. Places form one tree. At the top is the root, which has no name and whose key is `/`. Under it, every place is named by a path of segments, and each segment pairs a level with a value: the level says what kind of place it is (`org`, `unit`), the value says which one (`acme`, `u7`). A rule at a place applies there and everywhere under it.

The catalog MAY declare the **structure**: the level names, and which level may sit under the root and under which other level ([Section 5.2](#52-catalog-data-and-fingerprint)). A level MAY have several child levels, MAY sit under several parents, and MAY nest under itself, so a tree may be as deep as the application wants unless its structure says otherwise. A structure MAY also declare that a level sits under anything, the root and every level, as a folder or a media library does.

A catalog says one of three things about places. It declares a structure, and a key **fits** when the level of each of its segments is declared and may sit under the level before it, the root for the first. It declares that the application has no places, and only the root fits. Or it says nothing, and every canonical key fits: an engine then checks keys against the grammar alone, and the application validates places where it builds them. There is no middle way: a structure declares every level, or no level is checked.

An engine MUST refuse a key that does not fit, wherever it is given one: in a question, in a base, in a rule it is asked to validate ([Section 10](#10-changing-statements)). When answering a question, a rule at a key that does not fit is inert ([Section 5](#5-catalog)). It applies nowhere, whether read from statements or from grants ([Section 8.3](#83-reading)). An engine knows nothing about which resources or permissions belong at a level. Whether a given place exists, whether `acme` is a real organisation, is the application's knowledge: it answers that before it asks the engine. Places under the same parent have no order among themselves. One thing has one place at a time: a level that sits under several parents holds different things under each, never one thing with two keys, since a deny at one key would be bypassed at the other.

The **key** is the text of a place, and the only form an engine reads or writes. The root is `/`. Every other key writes its segments from the root down, each as `/`, the level, `=`, the value: `/org=acme/unit=u7`. A `/` starts every segment and appears nowhere else, so a key has as many segments as it has `/` characters. A level never contains `=`, so a segment splits at its first `=`, and a value MAY contain `=`, `:` or any other character that identifiers in the wild use: `/account=did:plc:abc`. [Appendix C](#appendix-c-abnf) gives the grammar.

A level is one word ([Section 5](#5-catalog)). A value is a non-empty sequence of Unicode scalar values, written in UTF-8 [RFC3629] and then percent-encoded as in [RFC3986], in uppercase hexadecimal, for every octet that [Appendix C](#appendix-c-abnf) does not allow literally. An octet that is allowed literally MUST be written literally. One place therefore has exactly one spelling, made of ASCII characters only. No segment can equal `.` or `..`, since every segment holds a `=`, so a URI parser leaves a key as it is [RFC3986].

A key is either canonical or refused. An engine MUST check that a key is canonical before computing anything from it, and MUST refuse one that is not. It MUST NOT repair a key into canonical form. An application MUST NOT build a key by joining text that was not encoded as a value. It parses a key, or asks an engine to build a key under another.

A value is matched by equality only. There is no pattern or prefix matching on values, because two patterns could cover one target without covering each other, and the places covering a target would no longer form a single line. An application that wants one place to cover a family of values declares the family as a level: `/family=shop/app=preview`, so that a rule at `/family=shop` covers every shop application.

Because no value contains `/`, the keys of the places under a place `K` are exactly the keys that begin with `K/`, except for the root, whose key already ends in `/`: the places under the root are every key other than `/` itself. A store that keeps keys as text and sorts them byte by byte finds them in one run: they all sort at or after `K/` and before `K0`, where `0` is simply the character that follows `/` in ASCII, so `K0` is the first key that begins with `K` and something other than `/`. `K` itself sorts before that run, and a sibling such as `/org=acme-x` MAY sort between `/org=acme` and the keys under it, so the run is the places under `K`, not `K` together with them. A store MAY keep a place in any form it likes, provided it yields the identical key back.

Example. The structure declares `org` under the root, and `unit` and `project` under `org`. `/org=acme/unit=u7` and `/org=acme/project=p3` both sit under `/org=acme`, and the level in each segment tells a unit from a project even when their values collide.

### 6.1. Coverage

A place covers itself and every place under it. The places covering a target are its **chain**, from the target up to the root, and they are totally ordered: each key after the first covers the previous key. Coverage orders places. It does not rank roles or subjects.

The procedure takes two keys, `S` where a rule sits and the target `T` of a question, and answers whether `S` covers `T`.

```
covers(S, T):
  if S == "/":                 return true
  if T == S:                   return true
  if T starts with S + "/":    return true
  return false
```

The chain of a key is computed from the key alone:

```
chain(T):
  result = [T]
  while T != "/":
    T = T with everything from its last "/" removed
    if T == "": T = "/"
    append T to result
  return result
```

In the example, the chain of `/org=acme/unit=u7` is itself, `/org=acme` and `/`. `/org=globex` does not cover it, because the segments differ, and `/org=acme/unit=u7` does not cover `/org=acme`, because it is longer.

## 7. Decision making

The application asks about one subject, one permission and one target at one time. It selects the applicable subjects and relationships and supplies the evidence ([Section 9](#9-what-an-engine-is-handed)). The engine MUST NOT infer the subject of the question, a contributing relationship or a policy boundary from names, the order of rules or branches, or the place hierarchy.

**One policy.** Without further composition, all supplied rules belong to the same policy. An assignment to the subject of the question contributes directly. Omitting links asserts a direct route to each selected assignment's source. For example, asking about Sam with an assignment from Origin gives the route `Sam → Origin`. Supplying links instead declares exactly which connections the reader can follow for assignments at this level. An empty collection of links is valid: only personal assignments at this level can contribute. A selected deny need not lie on a contributing route.

**Nested relationships.** A subject can pass on what remains of another subject's contributions after restrictions on that route. With `Sam → Middle → Origin`, an exclusion on Middle can cut what Sam receives from Origin through Middle. It does not cut a separate `Sam → Origin` route. An exclusion on Sam reaches both. Every contribution must start from an actual assignment. Repeated links, links to oneself and cycles are valid. Repeating a link does not add authority. An engine MUST terminate on finite evidence even when links form cycles. Traversing a cycle can only keep or remove possibilities for a given assignment. A different route to the same source can still avoid an exclusion.

**Combining policies.** The application can group rules and links into independent branches of a common policy. Each level supplies the links for its own assignments. Links from different levels or sibling branches MUST NOT be joined to create a route. All branches use the same catalog and answer the same question. A restriction governs contributions made directly in its policy and those received through any of that policy's branches, recursively. It MUST NOT affect a contribution outside that policy. If the same assignment contributes through several routes or policies, evaluate each use under its own restrictions. Combining policies never joins fragments of permission paths from different contributions.

**Whom a restriction selects and what it governs.** The application determines whether a restriction addresses the subject of the question, directly or through a relationship. It also specifies which policy contains the restriction. These facts MUST stay associated. A group can select members for a deny without supplying them any assignments. Membership alone does not create a separate policy. If a deny on Middle addresses Sam as a member in the one policy above, it reaches both routes, even the one that bypasses Middle. If only the branch containing the route through Middle has that deny, a direct route in an independent branch is unaffected.

**Finding candidates.** For a question about `p`, let `wanted(p)` contain `p` and every permission with a declared path to `p`, before applying restrictions. This set follows from the catalog alone. The engine considers only live rules at places covering the target. A rule can affect the answer only if it gives or restricts at least one member of `wanted(p)` (G5). Match exact permissions and wildcard spellings for each member. For all three kinds, also match the roles that give a member directly ([Section 7.1](#71-role-resolution)). These are candidates, not an answer. To decide, keep the declared arrows between members of `wanted(p)`.

An engine MUST refuse an unresolved role it encounters (G9). The application maintains references across catalog changes. A filter derived from the new catalog alone cannot report a reference it omits.

To find the rules on the chain of the target, an engine reads the place of each supplied rule. An absent place means the root. The engine compares a text with the keys of the chain. It MUST refuse as malformed an item that is not a rule in shape at all, such as a number, text or list, or a rule whose place is present and is not text ([Section 11](#11-errors)). A text equal to no key of the chain places the rule elsewhere, whatever its spelling. Unrelated rules are not validated in full. Finding them in a supplied list still takes work proportional to the list's length. An application can retrieve just the relevant rows ([Section 1](#1-introduction), [Section 13](#13-security-considerations)).

A question has one time, fixed when it is asked: the application gives it, or names the clock an engine reads once before it decides anything. An engine reads a clock at the resolution its language offers, and never coarser than one second. An engine MUST decide every step of the question against that one time (G6). The same holds for issuing, for a read of grants and for the validation of a rule.

An assignment contributes each concrete permission it gives directly, whether named explicitly, matched by a wildcard or supplied by a role. An assignment of a catalog role refers to the current definition. Changing the definition changes what that assignment gives without rewriting it. A separate direct assignment is independent of the role assignment.

**Testing a contribution.** Each restriction must itself be live, address the subject of the question, cover the target and govern the contribution. For example, if one roster suspends members in policy A and another suspends members in policy B, a person on only the first roster is not suspended in B.

- A **deny** blocks matching paths even if the contribution's route does not pass through the subject named by the deny. It applies regardless of the assignment's depth (G2).
- An **exclusion** blocks matching paths only if its subject occurs on this route and the assignment's original place covers the exclusion's place (G4, G7). In a flat selection the only subjects on a route are the subject of the question and the assignment's source. In a combination even an exclusion naming the subject of the question stays within its policy.

A path survives if none of these restrictions matches a permission on it ([Section 5.1](#51-implications)). A deny of an intermediate permission need not decide the question. The answer is allowed if at least one contribution has a surviving path to the requested permission. Otherwise it is denied (G1, G10).

**Returning a decision.** For statements, an allowed decision names an assignment with a surviving path. A denied decision names a deny matching the asked permission if one applies to the whole policy being evaluated. Otherwise the engine returns denied without naming a deciding rule. When several rules qualify, any one suffices. A deny confined to one branch is not a deciding rule for the combination.

The following procedure defines the result, not a required traversal. `evidence` here is the application's selection from statements. Filtering rules preserves their links and branch structure. `governs` tests whether the restriction belongs to the contribution's own policy or an enclosing combination. `contributions` keeps each assignment associated with its route and its position in the composition. The engine MUST preserve required refusals across branches. It MUST NOT treat a refusal as an empty branch or let a successful path hide it.

```text
ask(evidence, askedSubject, p, target, t):
  check the question and supplied evidence as required above
  active = select rules in evidence for askedSubject, live at t, covering target and related to p
  for each deny d in active:
    if d is on the whole policy and p in expand(value(d)): return denied, d
  for each contribution c in contributions(active, askedSubject):
    s = assignment(c)
    blocked = empty set
    for each restriction r in active:
      if not governs(r, c): continue
      if kind(r) == exclude:
        if subject(r) not in route(c): continue
        if not covers(place(s), place(r)): continue
      blocked = blocked union expand(value(r))
    if a path contributed by s ends at p and avoids blocked: return allowed, s
  return denied
```

The engine need not list every route, permission path or effective permission. It can pass the restrictions that govern a branch into the test for that branch. It MUST NOT discard alternatives that can change the answer under a restriction still to be applied. For example, `r:abc → r:jkl` and an assignment of `r:abc` give `r:jkl`. Adding a direct assignment of `r:jkl` does not change that answer. A common deny of `r:abc` distinguishes them: only the direct assignment still gives `r:jkl`.

An assignment of a pattern contributes all paths from each permission it selects. A role contributes only its surviving paths. For restrictions, `expand` selects the matching concrete permissions of a pattern or the surviving direct contributions of a role, not the permissions reached only by implication. A path must avoid blocked permissions at both ends and at every intermediate step. An engine can walk backwards from `p` along the declared arrows, skipping blocked permissions. It need not enumerate paths. Different contributions can have different restrictions, so a result for one set of blocked permissions need not hold for another.

An engine MUST refuse a question that names no permission, an unknown permission or a wildcard. Composing contributions to one question is distinct from requiring several independent decisions. The application chooses which permissions and targets an action requires. If both a principal's authority and a delegation limit must allow an operation, the application requires both answers. Treating the limit as another contributing policy could add authority.

Suppose only `r:abc` is given, with these direct implications:

```text
          ┌──→ r:jkl ──┐
r:abc ────┤             ├──→ r:xyz
          └──→ r:klj ──┘
```

Restricting `r:jkl` leaves a path to `r:xyz` through `r:klj`. Restricting both intermediate permissions leaves only `r:abc`. Restricting `r:abc` itself leaves nothing from that contribution. If the rule instead gives `r:*`, every matching permission is a separate starting point. In that case restricting `r:abc` alone leaves all three other permissions available.

### 7.1. Role resolution

A role name is made of ASCII letters of either case, digits, `-` and `_`, and has no bound on its length ([Appendix C](#appendix-c-abnf)). It never starts with `-`, which marks an exclusion in an entry, and is never made of digits alone, which is how grants write a position ([Section 8.4](#84-the-grants-object)). An identifier the application already keeps for a role, a UUID for example, is therefore a name as it stands. A name has one spelling and is compared byte by byte: `Editor` and `editor` are two roles.

An entry is a permission, a wildcard pattern or a role name. The grammar distinguishes them without consulting the catalog ([Appendix C](#appendix-c-abnf)). A leading `-` marks subtraction and is legal only in a role definition. Order carries no meaning. A role with no entries is valid and gives nothing.

Every reference must name a role in the catalog. References MUST NOT form a cycle, including through subtraction. An engine MUST refuse a definition containing both `x` and `-x` for the same literal permission, wildcard or role name. Overlap discovered through wildcard expansion, implication or composition is not such a contradiction.

Resolve a role by combining the paths contributed by its positive entries, then applying its own subtractions:

1. A concrete permission contributes all paths starting there, including its zero-edge path. A wildcard does the same for each matching permission. A role contributes only its surviving paths, not its subtraction rules.
2. A subtracted permission or wildcard selects the concrete permissions it matches. A subtracted role selects its surviving direct contributions, the permissions for which its zero-edge paths survive. It does not select permissions reached only by implication.
3. Remove every path containing any selected permission. This subtraction applies across all inputs to this role, not to independent assignments or to other roles that compose it.

For example, given `r:abc → r:jkl → r:xyz` and `r:abc → r:klj`:

```text
alpha = ["r:abc", "-r:jkl"]         → r:abc → r:klj
beta  = ["r:jkl"]                   → r:jkl → r:xyz
gamma = ["alpha", "beta"]           → both contributions
delta = ["alpha", "beta", "-r:jkl"] → r:abc → r:klj
```

Here `-alpha` selects only `r:abc`. It does not subtract an independent `r:klj`. An engine need not enumerate paths, but it MUST preserve which paths survive for each contribution.

When an engine encounters a role reference it cannot resolve, it MUST refuse the operation (G9). Skipping a missing definition could silently remove a restriction.

## 8. Grants

Grants let a resource server answer a question without contacting a store or an authorization server for every operation. The issuer takes the same rules, links and branches the application could supply directly. It does not retrieve the statements. The application may add its own claims, for example who approved an assignment. A claim does not grant a permission or alter a restriction ([Section 4](#4-invariants)).

The application can change the statements or which ones apply after issue. A reader cannot discover such changes from the grants alone. The application decides when that difference is acceptable.

Grants MUST preserve the effect of the supplied rules, routes and policy composition on covered questions. In particular, two branches sharing a subject or place do not thereby become one policy. A grant is a way to carry evidence, not a policy boundary.

**Open design.** Sections 8.1–8.5 describe an earlier proposal for comparison, not release requirements. That proposal assumes a single policy and direct sources. Its bundles cannot in general represent nested routes or independent policies. The shape, lookup tables, coverage, time handling, catalog comparison and corresponding operations, refusals and examples elsewhere in this draft are under review. In particular, the proposal below carries ends but not starts. A deny already scheduled at issue can take effect without any later write. Keeping only rules live at issue cannot reproduce that change.

### 8.1. What grants hold

In this proposal the issuer uses the applicable live rules for one subject at one time. The grants hold:

1. **The bases**, the places the grants speak for. The root when none is named. A target under no base is not covered.
2. **The authorization fields of each relevant rule**: its kind, its value as written, its place, and its end when it has one. Wildcards are kept as written. A catalog role travels in one of two ways, the same for every catalog role in the grants: with a **copy** of its definition and the definitions it references, or by its name alone. A copy keeps the role as it was at issue, whatever a later catalog declares. A name alone makes the grants smaller, and means what the catalog in force declares when they are read ([Section 8.3](#83-reading)). The concrete permissions the grants name are written once, in a table that definitions and entries point into.
3. **Bundles.** This proposal encodes the direct-source case of G4 without carrying the original identifiers. A numbered exclusion affects only assignments with the same number. An unnumbered exclusion can affect any assignment. Denies carry no number. These numbers encode a relationship between rules, not an additional authorization rule.
4. **The time they were issued**: their age is counted from it, and a read at an earlier time is refused.
5. **The revision of this format and the fingerprint of the catalog** they were issued under, so that an engine refuses a format it cannot read, and knows which part of the catalog has changed since.

This proposal does not require the identifiers or authors of the original statements. An application MAY add claims directly to the grants object ([Section 8.4](#84-the-grants-object)). Grant issuance does not imply copying application data from statements.

Grants freeze what the statements held at issue. A rule that ends later ends in the grants too, because its end travels with it: a value whose end has passed does not count, and nothing else changes. Later additions and removals of rules do not change the grants: the delay between such a write and the next issue is the application's choice, through the maximum age it gives its reads ([Section 8.3](#83-reading)) and the lifetime of the carrier it chose. An application that accepts no delay asks the statements directly ([Section 7](#7-decision-making)).

A later change in which statements the application would select does not alter grants already issued.

A copied definition stays as it was at issue. A catalog role carried only by name follows the catalog in force.

### 8.2. Issuing

In this proposal the issuer selects applicable rules live at issue ([Section 7](#7-decision-making)). A rule is kept when its place lies on the chain of a base or under a base. A rule above a base stays at its own place. An empty catalog role remains distinct from an unresolved reference (G9).

Whether catalog roles travel as copies or by name is the application's choice at issue. Copies come from the catalog, not a separate input. Issuing reads everything it is handed and MUST refuse it when any of it is malformed, since all of it goes into the grants.

For each distinct `subject` on a retained exclusion other than the subject of the question, choose a distinct positive integer. Mark the retained assignments and exclusions with that `subject` with this number. Leave all other items unnumbered. The numbers have meaning only within these grants.

Two engines issuing from the same statements for the same subject, bases and time MUST produce grants that read alike: the same answer for every permission, every target and every time. Their text MAY differ.

### 8.3. Reading

A read takes grants, one permission, one target and one time, and gives one of three answers: **allowed**, **denied**, or **not covered**. It refuses instead of answering when their format revision is not the engine's own, when the time of the read is earlier than the time of issue, when the grants are older than the maximum age the application gave, or when something it reads is malformed ([Section 11](#11-errors)). A refusal is not an answer, and the model does not say what the application does next.

The clock that reads grants is rarely the clock that issued them: another server reads them, or a browser. The application MAY therefore give a read a **clock tolerance**: a count of seconds by which the clock that reads may be off from the clock that issued, in either direction, as [RFC7519] allows for the times of a token. Under a clock tolerance `T`, a read at a time `t` refuses grants as issued in the future only when `t + T` is earlier than their time of issue, which serves a clock that runs behind, and `live(e, t)` below holds while `e + T` is later than `t`, which serves a clock that runs ahead: an end counts `T` later, for a deny and an exclusion as for an assignment. A read earlier than the time of issue answers from what the grants hold. This document names no clock tolerance, and none applies unless the application gives one. The same tolerance goes wherever an engine refuses grants as issued in the future. A question asked of statements, the issuing of grants and the validation of a rule take none: each has one clock, and an application that wants another time there gives that time ([Section 7](#7-decision-making)). G8 is stated without a clock tolerance: under one, a read and a question asked of the statements at the same time MAY differ on what ended less than `T` before it.

The application MAY also give a read a **maximum age**: a count of seconds. The **age** of grants at a time `t` is `t` less their time of issue. Under a maximum age `M`, grants answer while their time of issue plus `M` is later than `t`, as a rule that ends then is live, and a read at `t` refuses them as too old otherwise. A clock tolerance `T` moves that end as it moves every other: grants are then too old only when their time of issue plus `M` plus `T` is not later than `t`. This document names no maximum age, and none applies unless the application gives one. A maximum age goes wherever a clock tolerance does. It bounds the delay of [Section 8.5](#85-when-grants-are-issued-again).

A read looks only for what it asks ([Section 1](#1-introduction)). It reads the revision, the fingerprint, the time of issue and the bases, then the entries under the values it looks up, with their items, then the definitions of the roles it resolves. It checks the form of what it reads and of nothing else. Finding positions in `pm` or names in `ps` can still cost work proportional to those tables. Reporting divergence can require reading whole tables as described below. Checking a whole object is another operation, for where the application receives one ([Section 8.4](#84-the-grants-object)).

What a read checks, precisely. Of a member it uses, that it has the type stated: `nt` always, `ps` if present, `pm` when it looks a permission up in it, `pl` when an item names a place. Of an entry it looks up, the entry and every item in it. Of the place an item points at, that it is text, and beyond that nothing but whether it is byte-equal to a key on the chain of the target. A place that is not text gives a read nothing to compare, and the grants are malformed, as a rule with such a place is ([Section 7](#7-decision-making)). A text in another spelling of a key is at no place the question asks about, and the item is passed over, as a rule at such a key is. Of `pm`, the permission it looks up: found twice, the grants are malformed. Of a role name, its form once an entry is found under it or a definition it resolves names it. Of a definition, all of it once the role is resolved, the permissions its positions point at in `pm` included.

The read needs no store and no walk over a subject's statements. The catalog gives `wanted(p)` for the permission `p` ([Section 7](#7-decision-making)). Both assignments and restrictions can match any member of that set. The values it looks up are the spellings that can carry one of those permissions, four for each: for `report:write` they are `report:write`, `report:*`, `*:write` and `*`. In grants that hold `pm`, the first of the four is the permission's position there. It also tries the entries named after roles, as said next, and touches no other value.

A role is looked up by name too: the entries a read tries are those named after the roles that `ps` holds and after the roles in the catalog in force that directly give at least one member of `wanted(p)` after role resolution. An unrelated catalog role alone is not a reason to read an entry. It resolves a role only once an item under its name is live and at a place covering the target, by the procedure of [Section 7.1](#71-role-resolution). The reader resolves a role from its copy in `ps` or, for a role carried by name, from the catalog in force. An unresolved reference is an error (G9). The entries of every definition are read with the catalog in force.

```
read(grants, p, target, t):
  refuse when grants are of another format revision
  refuse when t is earlier than the time of issue
  refuse when a maximum age M is given and not live(time of issue + M, t)
  refuse when anything read below is malformed
  if no base covers target: return not covered
  D = every deny matching wanted(p), live at t and covering target
  denied_permissions = union of expand(value(d)) for every d in D
  if p in denied_permissions: return denied, a deny matching p
  X = every exclusion matching wanted(p), live at t and covering target
  for each given value (value v, place A, end e, bundle m) that meets wanted(p):
    if not live(e, t) or not covers(A, target): continue
    blocked = denied_permissions
    for each x in X:
      if covers(A, place of x) and (x has no bundle or bundle of x = m):
        blocked = blocked union expand(value(x))
    if a path contributed by v ends at p and avoids blocked: return allowed, that value
  return denied

live(e, t): e is absent, or e is later than t
```

This read uses the path test of [Section 7](#7-decision-making). A bundle identifies which exclusions apply to a contribution. In this single-policy proposal a deny applies across all contributions, so denies belong to no bundle. Under the catalog of issue, this procedure follows the expiration of the rules that were live at issue. It does not account for later starts.

**Under another catalog.** A read ignores the revision prefix and compares the two content segments of the fingerprint the grants carry with those of the catalog in force ([Section 5.2](#52-catalog-data-and-fingerprint)). The two segments do not weigh the same, because a role is written in permissions and never the reverse.

The first segment covers the permissions, the implications and the structure. Grants carry permissions, patterns and places as they were written and nothing of what they mean, so a read takes their meaning from the catalog in force, as a question asked of the statements does: a pattern matches the permissions declared now, an implication holds as declared now, and a permission the catalog does not declare, a pattern that matches none and a place that does not fit the structure are inert ([Section 5](#5-catalog), [Section 6](#6-place)). A first segment that differs never makes a read refuse.

The second segment covers catalog roles. A role carried as a copy is read from that copy. When the second segment matches, the engine can use the identical definition it has already resolved in the catalog. A catalog role carried by name alone is read from the catalog in force, as a pattern or an implication is: the name means what it means now. A difference in the fingerprint alone is not a refusal.

A difference between catalogs does not establish that the answer to a particular question changed.

A role the grants hold has **diverged** when the same name no longer means the same under the catalog in force. A copy has diverged when the catalog declares no role of its name, or one whose entries, each taken once and in any order, are not the same. A diverged role is read as the grants hold it: the subject keeps what it gave at issue until grants are issued again, and when that happens is the application's decision ([Section 8.5](#85-when-grants-are-issued-again), [Section 13](#13-security-considerations)). So that the application can decide, a read of grants of which a segment differs tells with its answer what has diverged: the segments that differ, the roles that have diverged, and the concrete permissions the grants name that the catalog does not declare. When both segments are the catalog's own, nothing has diverged and a read tells nothing. To tell what has diverged a read reads `pm` and `ps` whole, and the names of `nt` in grants that hold no `pm`, which it does only when a segment differs. An engine tells the same of grants without a question. It then reads the revision, the fingerprint and the time of issue, and those tables when a segment differs, and refuses what a read refuses of them. Having no target, it reads neither the bases nor any entry.

Several sets of one subject MAY be read together, for example a small set for the platform in a cookie and a deep set for a drive kept server side. A target is covered when any set covers it, and it is allowed only when every set covering it allows. Each set alone is exact for the targets it covers, so two sets disagree only when one was issued before a change: requiring every one to allow lets the older set's deny stand, which is the safe side. A set that refuses makes the read refuse, and what has diverged is told of all the sets read. Bases of sets read together SHOULD NOT cover each other, so that no rule is carried twice and reissued twice.

### 8.4. The grants object

Grants are written as one JSON object [RFC8259]. An engine reads the members below and ignores any other member of the object, so an application MAY add members of its own beside them, as a token carries claims of several kinds [RFC7519]. The defined fields retain their specified types and meanings. The order of members, of lists and of items carries no meaning, and neither does whitespace. Every number in a defined field is an integer, except a time ([Section 2](#2-conventions-and-notation)).

- `v`: the revision of this format, the string `"1"` for this document. A later revision of this document raises it only when a read of grants written under the earlier one would differ.
- `cf`: the fingerprint of the catalog the grants were issued under, including its revision prefix ([Section 5.2](#52-catalog-data-and-fingerprint)).
- `at`: the time of issue.
- `bs`: the bases, a list of canonical keys. Absent when the only base is the root.
- `pl`: the **place table**, a list of canonical keys, the root never among them. Absent when no item names a place.
- `pm`: the **permission table**, a list of the concrete permissions these grants name, each once: those that name an entry, and those the definitions in `ps` hold. It is not the catalog's list of permissions. It holds only what these grants name, and a position is a position in `pm`, never in the catalog. The two share their order: an engine that issues writes `pm` in the byte order of [Section 5.2](#52-catalog-data-and-fingerprint). A read does not depend on that order. An engine that issues writes `pm` when the grants hold `ps` and name at least one concrete permission, and not otherwise.
- `ps`: the **catalog role table**, an object mapping catalog role names to their definitions. Present when catalog roles travel as copies and the grants name at least one. It then holds every catalog role they name, in an entry or in a definition. Absent when catalog roles travel by name.
- `nt`: the **entries**, an object whose member names are the values carried: a pattern as written, a role name, or a permission. A permission is written as its name in grants that hold no `pm`, and as its position in `pm` in grants that hold one.

A **definition** is the list of the entries of a role ([Section 7.1](#71-role-resolution)), in any order. A role entry that names a concrete permission is written as the position of that permission in `pm`, an integer. One that excludes a concrete permission is written as `-` followed by that position, a string. Every other role entry is written as it is in the role, a string: a pattern, a role name, or `-` followed by either. A concrete permission is never written by its name in a definition.

A position is counted from 0. Where it is written in a string or as a member name, it is written in decimal digits, with no sign and no leading zero. No name can be taken for a position: a permission and a pattern hold a `:` or are `*`, and a role name is never made of digits alone ([Section 7.1](#71-role-resolution)).

An entry has three defined members: `a` for what is assigned, `d` for what is denied, `x` for what is excluded. Each can apply to a permission, a wildcard pattern or a catalog role. Each member is a list of **items**, and an item is a list of up to three elements: the index of the place in `pl`, or `null` for the root, then the end, or `null` when permanent, then the bundle number. Trailing elements that are `null` MAY be omitted, so `[]` is the root with no end and no bundle, `[3]` is the fourth place of `pl`, `[3,1794819600]` adds an end, and `[null,null,2]` is the root in bundle 2. Each item is read on its own, so the same item written twice changes nothing. An entry with no member, and a member with no item, say nothing and are not refused.

Grants are well formed when all of the following hold. An engine asked to **validate grants** checks every one, and MUST refuse them as malformed ([Section 11](#11-errors)) when one fails. A read checks those that bear on what it reads ([Section 8.3](#83-reading)), MUST refuse when one of them fails, and does not look at the rest:

- The object holds `v`, `cf`, `at` and `nt`, and every member above that is present has the type stated.
- `cf` is 12 lowercase hexadecimal digits and two segments of 11 characters of the URL-safe base64 alphabet, joined by `.`.
- Every key in `bs` and `pl` is canonical, and `pl` does not hold the root.
- `pm` holds permissions in their canonical form and nothing else, each once.
- Every name in `ps` is a role name, and every definition holds role entries in the form above and nothing else, with positions that exist in `pm`.
- Every name in `nt` is a pattern, a role name, or a permission: its name where the grants hold no `pm`, a position that exists in `pm` where they hold one.
- Each of `a`, `d` and `x`, when present, is a list of items.
- Every item holds at most three elements: a place index that exists in `pl` or `null`, an end that is a time or `null`, and a bundle number or `null`. A bundle number is an integer from 1 to 9007199254740991, the largest on whose value JSON implementations agree exactly [RFC8259], and an item of `d` holds none.

These checks are about form alone. Whether the catalog in force knows a permission, a pattern, a place or a role that the grants name is not one of them: an unresolved role encountered during evaluation is a separate error ([Section 8.3](#83-reading)).

An engine asked to validate grants then checks their time of issue as a read does, under the clock tolerance and the maximum age it is given ([Section 8.3](#83-reading)).

Grants that hold only some of the entries are grants too. An application MAY hand an engine the entries a question relates to and nothing else, with the tables they point into, and the engine validates what it is handed ([Section 9](#9-what-an-engine-is-handed)).

Zoe is allowed `report:*` and excluded from `report:write` at the organisation:

```json
{
  "v": "1",
  "cf": "000000000000.j8FpyzdhzXI.MKOBWugutsc",
  "at": 1794214800,
  "pl": ["/org=acme"],
  "nt": { "report:*": { "a": [[0]] }, "report:write": { "x": [[0]] } }
}
```

**Application example.** The application selects statements for Sue and her team. Sue's team is assigned `writer` at the organisation and excluded from `report:write` in the archives. Sue herself is allowed `report:write` at the organisation until Friday. Three values come out of this. The team has an exclusion, so what it gave forms bundle 1, while Sue's own assignment is in no bundle:

```
writer         given      at /org=acme                 bundle 1    from the team
report:write   given      at /org=acme, ends Friday    no bundle   from Sue herself
report:write   taken out  at /org=acme/area=archives   bundle 1    the team's exclusion
```

The grants are issued on Monday 2026-11-09 at 09:00 UTC, `1794214800`. Her assignment ends on Friday 2026-11-13 at 00:00 UTC, `1794528000`, so it is live on Thursday and ended on Saturday. A read in the archives closes bundle 1 only: `writer` no longer gives `report:write` there. Sue's own assignment is in no bundle, so the exclusion does not touch it, and on Thursday she writes. On Saturday her assignment has ended: denied. Had the exclusion been placed on Sue herself, it would carry no number and would take the permission out of everything, her own assignment included. If the application had supplied no exclusion for the team, its assignment would need no number.

The same grants as an object, with catalog roles by name:

```json
{
  "v": "1",
  "cf": "000000000000.j8FpyzdhzXI.MKOBWugutsc",
  "at": 1794214800,
  "pl": ["/org=acme", "/org=acme/area=archives"],
  "nt": {
    "report:write": { "a": [[0, 1794528000]], "x": [[1, null, 1]] },
    "writer": { "a": [[0, null, 1]] }
  }
}
```

Elsewhere in the organisation `writer` still gives `report:write` to Sue on Saturday, since the exclusion covers the archives only.

A flat application with no places writes no `pl` and items of `[]`. Ed, assigned `viewer` permanently and `editor` until next Monday, with catalog roles by name:

```json
{
  "v": "1",
  "cf": "000000000000.yL6oBLl7A34.lcuAMSVj_wg",
  "at": 1794214800,
  "nt": { "editor": { "a": [[null, 1794819600]] }, "viewer": { "a": [[]] } }
}
```

The same grants with copies, where the catalog declares `viewer = ["*:read"]` and `editor = ["viewer", "post:write"]`. The one concrete permission the two definitions name is written in `pm`, and `editor` points at it:

```json
{
  "v": "1",
  "cf": "000000000000.yL6oBLl7A34.lcuAMSVj_wg",
  "at": 1794214800,
  "pm": ["post:write"],
  "ps": { "editor": [0, "viewer"], "viewer": ["*:read"] },
  "nt": { "editor": { "a": [[null, 1794819600]] }, "viewer": { "a": [[]] } }
}
```

An application could add `"approvedBy": "alice"` to either grants object. The engine does not look up Alice or use her permissions. With or without the claim, Ed receives the same answers.

An application MAY carry grants in any other form, abbreviated, compressed or split into rows, as long as it converts to this object and back without changing any answer a read gives ([Section 4](#4-invariants)). An engine reads and writes this object only. A later revision of this document MAY define further members, and an application that wants its own names safe from that keeps the grants object under one member of its carrier and its own members beside it.

### 8.5. When grants are issued again

Grants need no reissue when a rule ends: every end travels with its value. They are out of date when the applicable statements change by a write or the application changes which statements apply, when the catalog changes what they rest on, or when the application moves or removes places they cover ([Section 10](#10-changing-statements)). For the catalog an engine gives the signal ([Section 8.3](#83-reading)): a read tells of diverged roles, and goes on answering with them for as long as the application accepts what they give. Grants that name catalog roles without copies follow the catalog and need no reissue when a catalog role changes. Of every other change grants tell nothing. The application decides the delay it accepts and gives it to its reads as their maximum age ([Section 8.3](#83-reading)). Grants older than that are refused, and the application issues them again. It MAY issue them again sooner, where it makes one of these changes itself. Where it accepts no delay, it asks the statements ([Section 8.1](#81-what-grants-hold)).

Grants have no end of their own. Without a maximum age they answer for as long as their carrier lives, and the lifetime of the carrier is then the longest any of these delays can be.

## 9. What an engine is handed

An engine reads no store. The application supplies the evidence for a question and chooses where and how to keep it. The application translates its selected statements into rules, links and branches. One record can yield several rules, and one rule can draw on several records. A store that already supplies the required information need not change its layout. The engine cannot tell whether the application omitted a rule, a link or a branch that would change the answer.

**A question asked of the statements** needs all live rules applicable to the subject that cover the target and relate to the permission asked ([Section 7](#7-decision-making)). The catalog supplies the role definitions. An application MAY use the candidate values and the chain of the target to narrow the read.

Matching values identify candidates, not which rules apply together. The application MUST supply enough information to distinguish:

- which restrictions address the subject of the question, even through groups that supply no assignments,
- which contributions belong to each policy and which restrictions govern the combination,
- which routes carry an assignment, including intervening subjects whose exclusions can cut a route, and
- the original place and time bounds of each relevant rule.

A flat list suffices for one policy with direct sources. The model requires no particular representation or enumeration of routes. A contributing relationship must apply at the target and time of the question. It does not change the original place of an assignment or restriction. An engine MUST preserve every distinction that can affect the decision. For example, knowing that Sam belongs to Middle and can receive assignments from Origin does not tell the engine whether Sam has a route to Origin outside Middle. Two assignments with identical fields can belong to independent policies. An application claim on a rule has no such meaning ([Section 4](#4-invariants)).

A batch MUST preserve which target, routes and policy composition go with each question. A deny on one chain does not necessarily cover another. A restriction in one policy does not necessarily govern another at the same target.

**Issuing grants** takes authorization information only from statements. The application supplies the rules, links and branches needed for the questions the grants must cover. A selection made for one question is not generally sufficient for another. [Section 8](#8-grants) discusses time coverage.

**A question asked of grants** needs the grants and nothing else: no statement is read ([Section 8.3](#83-reading)).

What is left out changes an answer in one direction or the other. An assignment left out can only turn an allowed answer into a denied one. Omitting a deny or an exclusion can turn a denied answer into an allowed one. Including a statement that does not apply to the subject can turn an answer either way ([Section 13](#13-security-considerations)). An application that narrows what it reads narrows by what the engine says a question needs, never by a rule of its own.

An engine compares the canonical forms of keys, permissions and subjects byte by byte ([Section 4](#4-invariants)). A read that folds case, ignores punctuation or matches by a pattern can hand an engine the statements of another place or of another subject. If the store distinguishes integer and string inputs for the same subject, the application MUST account for both when selecting evidence.

The places under a place are found by the range of keys that [Section 6](#6-place) gives, never by a pattern match, since a canonical key may hold characters that a pattern reads as wildcards. A question finds its rules by that same comparison: a rule written under another spelling of a key on the chain is not at that key, is not read, and is not reported ([Section 13](#13-security-considerations)).

The time of a question is the one the application gave, or the clock the engine read once ([Section 7](#7-decision-making)). An application that filters by start or end uses that same time. A rule that has ended counts for nothing and MAY be dropped for that question. This does not justify dropping it from evidence intended for other times.

A rule whose place no longer exists in the application is not an error: an engine never asks whether a place exists.

Rules, branches and grants MAY carry application claims such as an author or a note ([Section 4](#4-invariants)). Ignoring a claim for authorization does not remove it from an object the application shares.

## 10. Changing statements

The application owns the statements and every write to them. This document says how they answer a question. It does not say who may place, remove or edit one, and an engine checks no author: it never sees a write, and whoever can write where the statements are kept can write anything there. A rule on writes that an engine cannot enforce would be a promise this document cannot keep.

An application gates its writes with the questions this document answers. Whether someone may change who holds what at a place is a permission of the application's own, asked like any other, at the place of the change. Whether a writer may hand out more than they hold, write about themselves, restrict a subject who holds more than they do, or stand above every restriction is the application's rule too, and applications differ on each. [Section 13](#13-security-considerations) says what such a rule has to consider.

An engine validates the rule, not the application's storage format or the author of the write. Asked to **validate a rule**, it MUST refuse a kind other than `assign`, `exclude` or `deny`, a subject that does not yield a non-empty string under [Section 3](#3-terminology), a value that is not a known permission, matching pattern or catalog role, a place that is not canonical or does not fit the structure, a start or end that is not a time, or an end that is not later than the time of validation. An application SHOULD validate each rule before storing it.

Validation is not a gate on reading. What an application writes without it is read by the same rules as anything else: an unknown permission or a place that does not fit is inert ([Section 5](#5-catalog), [Section 6](#6-place)), an unresolved role reference is refused ([Section 7.1](#71-role-resolution)), and what a question reads that is not in its canonical form is refused as malformed ([Section 11](#11-errors)). What a question does not read is not checked: a rule at a key that is not canonical is at no place a question asks about, and counts for nothing, silently. Validation before the write is what catches it.

The application decides how to identify, update and remove statements. It also maintains references to catalog roles. Before removing or renaming a role it must account for references in assignments, exclusions, denies and other role definitions, including rules scheduled to start later.

An engine cannot know that a thing moved. A move is the application's: it rewrites the keys of the statements at and under the old place, and issues again the grants that covered the old place or the new one ([Section 8.5](#85-when-grants-are-issued-again)). Until it does, those grants answer as they did before the move.

## 11. Errors

An engine refuses rather than guesses. Every refusal names one of the reasons below, so that an application can tell them apart in its own logic, and the model does not say how a refusal is carried in a given language or what the application does next. A refusal is never one of the answers allowed, denied or not covered.

- **invalid catalog**: the catalog breaks a rule of [Section 5](#5-catalog). The engine has no catalog.
- **unknown permission**: a permission not in the catalog, in a question, or in a rule being validated. When answering a question, the engine treats a rule naming one as inert in either form of evidence ([Section 5](#5-catalog)).
- **outside the structure**: a canonical key that does not fit the structure, in a question, in a base or in a rule being validated. When answering a question, the engine treats a rule at such a key as inert in either form of evidence ([Section 6](#6-place)).
- **malformed**: an invalid subject ([Section 3](#3-terminology)), a key, a permission, a pattern or a role entry that does not match its canonical form, `*:*` and a non-canonical key included, and a time that is not a `NumericDate`, in what an operation reads, an item handed over as a rule that is not one in shape at all or whose place is present and is not text ([Section 7](#7-decision-making)), and grants that fail a check of [Section 8.4](#84-the-grants-object), in a validation of the whole or in the part a read meets.
- **invalid question**: no permission, or a wildcard.
- **invalid role**: an operation encounters a role reference it cannot resolve ([Section 7.1](#71-role-resolution)).
- **already ended**: a rule being validated whose end is not later than the time of the validation.
- **other format**: grants whose revision is not the engine's own.
- **issued in the future**: grants whose time of issue is later than the time of the read, by more than its clock tolerance when the application gives one ([Section 8.3](#83-reading)).
- **too old**: grants whose time of issue plus the maximum age the application gave is not later than the time of the read, its clock tolerance added when it gives one ([Section 8.3](#83-reading)).

## 12. Limitations

What the model does not do, with what an application does instead.

**A key is a position, not an identity.** The model knows a thing only by where it sits. When a thing moves, its key and the keys under it change, and the application rewrites the statements there and reissues the grants that covered them ([Section 8](#8-grants), [Section 10](#10-changing-statements)). When a place is deleted and its value used again for another thing, the statements left there apply to the new thing. An application that must tell two things apart over time uses stable identifiers as values and removes the statements of what it deletes.

**Deep trees cost space, and so do many short-lived statements.** A key carries its whole ancestry, and grants write each place once. A subject with many dated shares carries one item per share, and a carrier the size of a cookie holds a few dozen of them, whatever the form. An application with deep trees or many shares carries grants server side, or issues them for a base near the target, and it states the limit of the carrier it chose.

**No rule on who writes.** The model answers questions and checks no author. Who may place, remove or edit a statement is the application's rule, gated with a question of its own ([Section 10](#10-changing-statements)).

**No rank or override.** A subject assigned `*` at the root cannot use that assignment to overcome an applicable deny. An independent branch can still allow because the deny does not govern that branch, not because its subjects rank higher. A deny on the combination leaves no branch exempt. Authority to remove a restriction does not exempt anyone from it.

**No combined questions.** A question names one permission at one place. An application whose action needs several, all of them or any of them, at one place or at several, asks each and combines the answers itself: which combination an action requires is its own rule ([Section 7](#7-decision-making)).

**No application-defined conditions.** The engine checks a rule's optional start and end. Application claims do not add conditions. A restriction that depends on the state of a thing is asked as a different permission for that state, named on the resource, such as `archived-report:write`. An attribute of the request, the network or the time of day is the application's to check before it asks.

**No inference about relationships.** The application determines which relationships count at the target and time of the question. The engine interprets the supplied routes and policy composition. It does not infer a contributing route from organisational containment, or a separate policy from a group, a database or a session.

**No rule for the direct children of a place only.** A rule reaches everything under its place. An application that wants a rule for one level gives those things a place of their own.

**No cap cut against what statements give.** The model adds and blocks, it never intersects. A credential that may do less than its user is the application's, outside the statements.

**Recovery is outside the model.** The model keeps no way back. A deny placed too wide blocks whoever it names until it is removed, and removing it is a write like any other: the application decides who may make it, and keeps that path gated on its own.

## 13. Security considerations

**Supply the complete evidence for the operation.** The application MUST supply the applicable statements and preserve their relationships ([Section 9](#9-what-an-engine-is-handed)). The engine cannot recognize a missing deny, a route invented by flattening a selection or a restriction placed in the wrong policy. An application MUST NOT treat a failed or incomplete lookup as proof that no restriction applies.

**Protect policy boundaries.** The application controls who may select subjects, change relationships and place a rule in a policy. It MUST NOT let an untrusted caller move a restriction into the common policy, move an assignment outside a restriction or omit a shared suspension by choosing a different branch. Checking independent branches as fallbacks without the common restrictions can allow an operation the combination denies.

**One identifier per subject.** The engine compares subject identifiers byte by byte. Collisions can make statements about one subject apply to another. Different spellings can cause restrictions to be missed. An application MUST keep identifiers distinct after expanding any integer shorthand, use one spelling for each and never reuse one. If two sources both issue `42` for different subjects, the application needs distinct identifiers for them. It MUST NOT rely on the difference between `42` and `"42"`.

**Ancestry comes from where the thing is.** An engine trusts the ancestry written in a key. A key built from a request alone, from a route or a parameter, lets a caller claim a position its thing does not have and be answered for that position. An application MUST derive the key from where the thing actually is, or check the claimed key in the action's own read of the thing, and MUST NOT take the ancestry from the request alone.

**A read checks only what it reads.** A question asked of statements reads those at the keys of its chain, and a read of grants the entries it looks up ([Section 7](#7-decision-making), [Section 8.3](#83-reading)). Neither checks the rest, so neither reports what is wrong elsewhere: a deny written under a key that is not canonical, or under another spelling of a place, is at no place a question asks about and blocks nothing, silently. Validation before the write is the only check such a rule meets ([Section 10](#10-changing-statements)). An application that receives grants it did not issue itself validates them whole, once, where it receives them ([Section 8.4](#84-the-grants-object)).

**One spelling per name.** Two spellings of one accented name are two places, and a deny placed at one is missed at the other. An application MUST bring every name to one form before it becomes a value in a key.

**Clock and unit.** A read lifts an ended deny or exclusion on its own. A clock that runs ahead lifts them early, and a time counted in the wrong unit lifts them at once or never. An engine cannot tell a wrong unit: a count of milliseconds is a `NumericDate` too, of a far future. Every time in the model is a count of seconds ([Section 2](#2-conventions-and-notation)), and the unit of a time is the application's to get right where it writes one. An engine applies no clock tolerance of its own. The one an application gives a read of grants ([Section 8.3](#83-reading)) moves denies and assignments alike: an assignment with an end lasts that much longer, so does a deny with an end, and so do grants under a maximum age. An application keeps it small, [RFC7519] speaks of no more than a few minutes, and sizes it for the clocks it knows: a browser's may be off by any amount. A question asked of statements takes no clock tolerance, and an application that wants one there gives an earlier time.

**A deny restricts an identity, not content.** A subject denied a permission still obtains whatever the application serves without identification, by asking from another browser, another device or another network. An application that needs content kept from someone MUST NOT serve that content to requests that do not identify themselves.

**Role edits affect restrictions too.** Removing a permission from a role can restore access where a deny or exclusion names that role. The application decides who may make such changes.

**Unrestricted writes can grant authority.** The model checks no author ([Section 10](#10-changing-statements)). A caller allowed to write arbitrary assignments can give themselves any declared permission that the applicable restrictions leave available. The application decides what the caller must hold to make each write, whether callers may write about themselves and whether they may restrict someone who holds more than they do. It checks before writing.

**What grants reveal.** Grants can reveal places and permissions, including restrictions. The proposed bundle numbers can also reveal which statements share a subject identifier. Whoever reads the carrier learns that much, including the key of a place the subject is excluded from. An application that must hide the existence of a place from a subject keeps that subject's grants away from the subject, in a server-side session for example.

**Grants are trusted as given.** An engine reads the grants it is handed. It cannot tell whether they were altered, whether newer ones exist, or whom they were issued for, since grants name no subject. An application MUST carry grants so that they cannot be altered and stay bound to the subject they were issued for, as a signed token or a server-side session does, and MUST NOT read together sets issued for different subjects.

**Not covered and refused are not allowed.** A read that answers not covered, or that refuses, has allowed nothing. An application MUST NOT perform the action on either: it asks another set of grants or the statements, or it declines.

**The catalog is authority.** Changing the catalog changes what subjects hold without any statement being written. A new permission falls under every wildcard that matches it. A new implication can create a path around an existing restriction. An edited catalog role changes for everyone assigned it. No rule of this document checks a change of the catalog. An application SHOULD review one as it would a change to the statements.

**Copies of catalog roles outlive a change of the catalog.** Grants that hold copies use the definitions from issue ([Section 8.3](#83-reading)). Removing a role or an entry from it does not change those copies. A read reports which definitions have diverged. The application decides whether to use that evidence. Grants have no end of their own, so the delay lasts at most as long as the maximum age the application gives its reads, or as their carrier when it gives none ([Section 8.5](#85-when-grants-are-issued-again)).

**Keys have no bound in the model.** An engine checks a key against its grammar, and against the structure when the catalog declares one, before computing anything. A structure in which no level nests under itself bounds the depth of every key. A value has no bound, and neither has the depth where a level nests under itself, so an application MAY refuse keys over a length or depth it declares, so that a hostile request cannot hand it a chain of thousands of places.

**Roles have no bound in the model.** The application may limit the size and depth of role definitions it accepts. An engine need not enumerate every path through nested roles to answer a question.

**Choose evidence for the consequences of a stale answer.** The more harm a delayed revocation could cause, the stronger the reason to check current statements and the data used to select them. This can matter as much for reading sensitive information as for changing access. A statement check is only as current as the data the application supplies. The application decides how much delay is acceptable for each operation and whether to rely on grants.

## 14. References

- RFC 2119, Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, March 1997. [RFC2119]
- RFC 8174, Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, May 2017. [RFC8174]
- RFC 5234, Crocker, D. and P. Overell, "Augmented BNF for Syntax Specifications: ABNF", STD 68, January 2008. [RFC5234]
- RFC 7519, Jones, M., Bradley, J. and N. Sakimura, "JSON Web Token (JWT)", May 2015. [RFC7519]
- RFC 8259, Bray, T., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, December 2017. [RFC8259]
- RFC 3986, Berners-Lee, T., Fielding, R. and L. Masinter, "Uniform Resource Identifier (URI): Generic Syntax", STD 66, January 2005. [RFC3986]
- RFC 3629, Yergeau, F., "UTF-8, a transformation format of ISO 10646", STD 63, November 2003. [RFC3629]
- RFC 7638, Jones, M. and N. Sakimura, "JSON Web Key (JWK) Thumbprint", September 2015. [RFC7638]
- RFC 6234, Eastlake 3rd, D. and T. Hansen, "US Secure Hash Algorithms (SHA and SHA-based HMAC and HKDF)", May 2011. [RFC6234]
- RFC 4648, Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", October 2006. [RFC4648]

## Appendix A. Scenarios

Each scenario describes the relevant rules and relationships and the answers the model gives. The answers hold when asked of the statements and when asked of grants issued from them. Unless a scenario says otherwise, the application uses one policy with direct sources and nothing changes over time. Teams and memberships belong to the application. It supplies the applicable statements and preserves the relationships needed to answer the question.

**A.1. One person and an assistant, no places.** Ed is allowed `*` at the root. He runs an agent, `assistant`, which is allowed `post:read` and `post:draft`.

- The assistant reads a post: allowed. Drafts one: allowed. Publishes one: denied, nothing gives it.
- Ed publishes a post: allowed.
- The assistant is then allowed `post:publish`: from then on it publishes. Whether the assistant could have written that statement itself is the application's rule ([Section 10](#10-changing-statements)).

**A.2. A code forge.** Organisations hold repositories. For each member, the application includes the relevant statements about their teams. The web team is assigned `writer` at one repository, and Lea is assigned `developer` at one project by name. Mel holds `access:manage` at that project, a permission the application asks before it lets anyone change access there, and her grants live in a cookie the application accepts for an hour.

- A member of the web team writes in that repository: allowed. In another repository: denied, nothing gives it there.
- Lea, anywhere under her project: whatever `developer` gives, since an assignment reaches everything under its place.
- Mel's `access:manage` is removed. A minute later the application checks current statements before letting her change access: denied. Her earlier grants would still allow the same operation. The application chose statements here because it cannot accept that delay ([Section 13](#13-security-considerations)).

**A.3. A cloud account tree.** The platform's owner is allowed `*` at the root. Every subject of the organisation `acme` is in its members group. Tom is allowed `*` at `acme` and is in that group.

- A deny of `audit-log:delete` is placed on the members group at `acme`. Tom deletes an audit log: denied, whatever gives it. A member who joins next month: denied. The owner's own people, outside the group and allowed at the root: allowed.
- A deny of `report:read` is placed on the owner at `acme`. The owner reads a report at `acme`: denied, although allowed `*` at the root. At another organisation: allowed. Nobody stands above a rule ([Section 12](#12-limitations)).
- Dan is allowed `*` at `acme` and denied `report:read` in its archives. Dan reads a report in the archives: denied. Elsewhere in `acme`: allowed. With an exclusion in place of the deny, an assignment of `report:read` on Dan at one archive gives it back there.

**A.4. A shared drive.** Folders nest under a drive. The marketing group is assigned `viewer` at the drive. Pat's grants are issued for the drive only. Sue is allowed to read one file for two hours.

- A file added to a folder later: readable by the group, with no statement written.
- Three hours on, Sue reads her file: denied. Everything else she holds: unchanged, and nothing was issued again.
- Pat asks about the platform's billing page: not covered, never denied.
- A folder is limited to people added directly: the application asks `limited-file:read` there, which `viewer` does not include, and only direct assignments of it count.
- A unit moves to another drive and its statements are rewritten: a deny placed at the old drive no longer applies under the new one.

**A.5. A chat server.** Channels sit under the server. Gil is assigned `player` at the server.

- A deny of `match:join` is placed on Gil until next Monday after three strikes: Thursday, join: denied. Next Tuesday: allowed, with nothing issued again.
- An exclusion of `chat:send` on Gil at the server and an assignment at the help room: lobby, denied. Help room, allowed.
- A deny of `*:send` on Gil at one channel: muted there in every state of the channel, not elsewhere.

**A.6. A workspace of pages.** The organisation keeps its archives under one place that holds nothing else. The leads group is assigned `lead` at the organisation, which includes writing reports. The writers group is assigned `writer` there and is excluded from `report:write` at the archives. Mona is in both groups, Wes is a writer only.

- Mona writes in the archives: allowed, through `lead`. Wes: denied. Wes elsewhere: allowed.
- An exclusion of `report:write` on Mona herself at the archives and an assignment on her at the archive of 2024: 2019, denied. 2024, allowed. An archive created later, denied. An active report in a project, allowed, through `lead`.
- Zoe is allowed `report:*` and excluded from `report:write` at the organisation: read, allowed. Write, denied.
- Hal, a writer only, joins the leads group and grants are issued again: writes in the archives.

**A.7. A cluster.** Namespaces sit under the cluster. Groups come from outside: the application reads their statements with every question.

- A group assigned a role in one namespace: nothing in another namespace. The same group assigned at the cluster: every namespace.
- A subject the application reports no group for: nothing, however many bindings its groups have.
- Alice is allowed `report:read` at `/org=acme`: nothing at `/org=acme-x`, a neighbour with a similar name.

**A.8. An exception for one person.** The application includes HR's statements when asking about Irene or her colleague. It stores one exception for Irene, without copying HR's assignments:

```text
HR      assign   file:read  /drive=company
Irene   exclude  file:read  /drive=company/folder=archive
```

Irene can read elsewhere in Company, but not in Archive. Her colleague can still read Archive. If another source gives Irene `file:read` at Company or Archive, the exclusion still applies. An assignment inside Archive, at `/drive=company/folder=archive/file=notes`, restores her access to Notes. Replacing the exclusion with a deny would block that assignment too.

**A.9. Two routes to one source.** Origin assigns `report:read` at the root. Middle excludes `report:read` there. Sam receives Origin's assignment through Middle. No other rule applies.

```text
Sam → Middle → Origin
Sam → Origin             (additional direct route)
```

- Only the first route: denied. Middle's exclusion reaches the assignment on that route.
- Add the direct route without changing a rule: allowed. The exclusion does not reach that route.
- Replace Middle's exclusion with a deny addressing Middle's members in the same policy: denied on both routes. Sam is a member even when using the direct route.
- Instead, put the route through Middle and its deny in one branch and the direct route in an independent branch: allowed. A deny on their combination would block both.

**A.10. One event, two policies.** Lee is on a tenant's suspended editors list. It supplies no assignments. Lee has a personal assignment of `event:edit` at the company and a team assignment of it at the event. The event is under the company. The tenant policy denies `event:edit` to everyone on the list at the company. The application asks whether Lee may edit that event.

```text
Combined policy
  ├── Tenant policy    Personal and team assignments, deny on the suspended editors list
  └── Support policy   Independent assignment of event:edit to the support team
```

- Lee is not on Support: denied. Both tenant assignments are blocked, including the narrower one.
- Lee joins Support: allowed through Support. No tenant assignment has been restored.
- The platform denies Lee `event:edit` on the combination at the event: denied. Remove that deny: allowed through Support again.
- Lee leaves Support while still on the list: denied. Remove Lee from the list: allowed through the tenant policy.

## Appendix B. Pseudocode notation

Procedures are written as indented blocks. `for each` iterates a set in no particular order unless the text says "from the root down". `return` ends the procedure with its answer and, where the text says so, the rule or value that decided. Sets are written with `union`, `minus` and `intersected with`. `a in S` tests membership. Names in `code` refer to procedures or sets defined in the surrounding text. Nothing in a procedure performs input or output: every rule it reads was handed to it.

## Appendix C. ABNF

Keys of places ([Section 6](#6-place)):

```
place       = root / 1*segment
root        = "/"
segment     = "/" level "=" value
level       = word
value       = 1*( literal / pct-encoded )
literal     = ALPHA / DIGIT / "-" / "." / "_" / "~"
            / "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / ","
            / ";" / "=" / ":" / "@"
pct-encoded = "%" uphex uphex
uphex       = DIGIT / %x41-46
word        = lowalpha *( lowalpha / DIGIT / "-" / "_" )
lowalpha    = %x61-7A
```

ALPHA and DIGIT are defined in [RFC5234]. `word` is shared with permissions below. `level` never matches `=`, so a segment ends its level at its first `=` and no key parses in two ways. The grammar alone admits keys that are not canonical. A key is canonical when, in addition, `pct-encoded` appears only for an octet that `literal` does not match, and the octets of each value once decoded form valid UTF-8 [RFC3629]. Whether a canonical key fits the structure is a separate check ([Section 6](#6-place)). Every canonical key is a `path-absolute` of [RFC3986].

Permissions and role entries ([Section 5](#5-catalog), [Section 7.1](#71-role-resolution)):

```
permission  = word ":" word
pattern     = "*" / word ":" "*" / "*" ":" word / permission
role-name   = ( ALPHA / "_" ) *namechar
            / 1*DIGIT ( ALPHA / "_" / "-" ) *namechar
namechar    = ALPHA / DIGIT / "-" / "_"
role-entry  = pattern / role-name / "-" ( pattern / role-name )
```

A `permission` is a `pattern` without `*`. Every `permission`, `pattern` and `role-name` has exactly one spelling, so each is canonical as written. `*:*` is not a `pattern`. A `role-name` never starts with `-` and is never made of digits alone, so a `role-entry` reads in one way and no name is taken for a position in grants ([Section 8.4](#84-the-grants-object)).

A time ([Section 2](#2-conventions-and-notation)) is a `number` of [RFC8259], and has no grammar of its own in this document.

[Section 8.4](#84-the-grants-object) describes the proposed JSON representation of grants.

[RFC2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC8174]: https://www.rfc-editor.org/rfc/rfc8174
[RFC5234]: https://www.rfc-editor.org/rfc/rfc5234
[RFC7519]: https://www.rfc-editor.org/rfc/rfc7519
[RFC8259]: https://www.rfc-editor.org/rfc/rfc8259
[RFC3986]: https://www.rfc-editor.org/rfc/rfc3986
[RFC3629]: https://www.rfc-editor.org/rfc/rfc3629
[RFC7638]: https://www.rfc-editor.org/rfc/rfc7638
[RFC6234]: https://www.rfc-editor.org/rfc/rfc6234
[RFC4648]: https://www.rfc-editor.org/rfc/rfc4648
