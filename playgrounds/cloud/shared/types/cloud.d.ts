declare module "nuxt/schema" {
  interface RequestEventContext {
    cloud?: CloudContext;
  }
}

export type ResourceKind = "org" | "folder" | "project" | "bucket" | "service" | "secret";

export interface Resource {
  id: string;
  kind: ResourceKind;
  name: string;
  place: string;
}

export interface CloudContext {
  resources(): Promise<Resource[]>;
}
