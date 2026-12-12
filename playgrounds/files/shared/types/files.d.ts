export type ItemKind = "drive" | "folder" | "file";

export interface Item {
  id: string;
  kind: ItemKind;
  name: string;
  place: string;
}
