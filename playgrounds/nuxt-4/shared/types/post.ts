export interface Post {
  id: string;
  title: string;
  author: string;
  status: "draft" | "published";
}

export interface PostNotice {
  published: Pick<Post, "id" | "title">;
}
