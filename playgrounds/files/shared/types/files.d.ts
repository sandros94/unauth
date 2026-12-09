declare module "nuxt/schema" {
  interface RequestEventContext {
    files?: FilesContext;
  }
}

export type ItemKind = "drive" | "folder" | "file";

export interface Item {
  id: string;
  kind: ItemKind;
  name: string;
  place: string;
}

export interface Home {
  org: { id: string; name: string } | null;
  drives: Item[];
  shared: Item[];
}

export interface Folder {
  folder: Item;
  parent: Item | null;
  items: Item[];
  roles: string[];
}

export interface FilesContext {
  home(): Promise<Home>;
  folder(id: string): Promise<Folder>;
}
