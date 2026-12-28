# Stored roles

Experimental design, not part of the [UnAuthZ model](../UNAUTHZ.md). This note explores how an application could define roles at runtime. It specifies no interface or storage format.

## Where stored roles fit

```text
Catalog → application-defined stored roles → statements
Catalog ──────────────────────────────────→ statements
```

A _stored role_ is a named blueprint an application can create or edit at runtime to populate statements. For example, an organisation can define a role for its reviewers without changing the catalog shared by all organisations. The catalog defines the available permissions, implications and catalog roles. A stored role introduces no new permission.

The definition says what the role contributes. A statement says who receives it or is restricted by it, where and when. A question still names a concrete permission, never a role.

An application that supports stored roles today must supply statements that conform to [UnAuthZ](../UNAUTHZ.md#3-terminology). A stored name alone is not a catalog role. Grant issuance takes its authorization evidence from statements, not from stored role definitions.

## Names and references

A stored role has a name and a list of entries. Its name follows the [role name grammar](../UNAUTHZ.md#appendix-c-abnf). Names compare byte for byte. A name must identify one definition wherever the application uses it. The application decides how to distinguish roles belonging to different tenants.

**Catalog role names are reserved.** A stored role cannot use a catalog role's name, even if the two definitions currently agree. Neither definition takes precedence. If a new catalog role would take an existing stored name, the application must resolve the conflict and migrate the affected references before deploying that catalog. References include subtractions such as `-reviewer`.

A catalog role can refer only to other catalog roles. A stored role can include or subtract permissions, wildcard patterns, catalog roles and other stored roles. References must resolve and must not form cycles, including through subtraction. An empty role contributes nothing. A missing definition is an error, not an empty role.

## What the blueprint must preserve

The [role composition rules](../UNAUTHZ.md#71-role-resolution) apply regardless of where a definition originates. Consider this catalog and stored role:

```text
Catalog:      r:abc → r:jkl → r:xyz
              r:abc → r:klj
              base = ["r:abc"]

Stored role:  reviewer = ["base", "-r:jkl"]
Result:       r:abc → r:klj
```

Three translations would change the result:

- Assigning just `r:abc` restores the path through `r:jkl`.
- Adding `exclude r:jkl` for the subject can also block an independent assignment of `r:jkl`.
- Assigning `r:klj` directly lets it survive a restriction on its only source, `r:abc`.

A future design must preserve both the surviving paths and which contribution each subtraction affects. If the application cannot express a blueprint faithfully with the available catalog and statements, it cannot substitute one of these translations and expect the same answers.

## Application responsibility

The application decides who may author a role, which entries an author may use, and how changes reach dependent roles and affected subjects. Editing a shared definition can change access for people the author never assigns directly. The application must account for that authority when it permits edits.

The catalog, stored roles and statements need not live together. How to preserve a role's meaning when producing statements without imposing a storage layout remains a research question.
