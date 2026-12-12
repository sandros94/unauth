import type { UnauthErrorCauseMap } from "../error.ts";

export type StatementKind = "allow" | "assign" | "deny" | "exclude";

export interface Statement {
  kind: StatementKind;
  subject: string;
  value: string;
  place?: string;
  expiresAt?: number;
}

export type StatementIdentity = Pick<Statement, "kind" | "subject" | "value" | "place">;

export interface StoredRole {
  name: string;
  entries: readonly string[];
}

export interface SubjectStatements<TStatement extends Statement = Statement> {
  subject: string;
  statements: readonly TStatement[];
  roles?: readonly StoredRole[];
}

export interface Question<TPermission extends string = string> {
  permission: TPermission;
  place?: string;
}

export interface Decision<TBy = Omit<Statement, "subject"> & { subject?: string }> {
  allowed: boolean;
  covered: boolean;
  by?: TBy;
  diverged?: Diverged;
}

export interface Diverged {
  segments: ("permissions" | "presets")[];
  permissions: string[];
  presets: string[];
}

type ValidationIssueCode =
  | "ERR_AUTHZ_MALFORMED"
  | "ERR_AUTHZ_PERMISSION_UNKNOWN"
  | "ERR_AUTHZ_PLACE_OUTSIDE"
  | "ERR_AUTHZ_ROLE_INVALID"
  | "ERR_AUTHZ_STATEMENT_ENDED";

export type ValidationIssue = {
  [TCode in ValidationIssueCode]: {
    code: TCode;
    path: (string | number)[];
    message: string;
    cause: UnauthErrorCauseMap[TCode];
  };
}[ValidationIssueCode];

export interface Validation<TValue> {
  issues: ValidationIssue[];
  value?: TValue;
}

export type GrantsPart = "presets";

export interface Grants {
  v: "1";
  ct: string;
  at: number;
  bs?: string[];
  pl?: string[];
  pm?: string[];
  ps?: Record<string, GrantsRoleEntry[]>;
  sr?: Record<string, GrantsRoleEntry[]>;
  nt: Record<string, GrantsEntry>;
  [member: string]: unknown;
}

export type GrantsRoleEntry = string | number;
export interface GrantsEntry {
  a?: GrantsItem[];
  d?: GrantsItem[];
  x?: GrantsItem[];
}

export type GrantsItem = [place?: number | null, end?: number | null, bundle?: number | null];
