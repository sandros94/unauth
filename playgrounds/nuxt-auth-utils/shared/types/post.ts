export interface Post {
  id: string;
  title: string;
  author: string;
  status: "draft" | "published";
}
