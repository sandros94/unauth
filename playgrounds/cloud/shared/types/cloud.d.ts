export type ResourceKind = "org" | "folder" | "project" | "bucket" | "service" | "secret";

export interface Resource {
  id: string;
  kind: ResourceKind;
  name: string;
  place: string;
}
