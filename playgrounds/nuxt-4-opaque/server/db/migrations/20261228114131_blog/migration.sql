CREATE TABLE "blog_roles" (
	"name" text PRIMARY KEY,
	"entries" text[] NOT NULL
);
--> statement-breakpoint
CREATE TABLE "blog_posts" (
	"id" serial PRIMARY KEY,
	"author" text,
	"title" text NOT NULL,
	"status" text DEFAULT 'draft' NOT NULL
);
--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN "role" text DEFAULT 'reader' NOT NULL;--> statement-breakpoint
ALTER TABLE "blog_posts" ADD CONSTRAINT "blog_posts_author_users_id_fkey" FOREIGN KEY ("author") REFERENCES "users"("id") ON DELETE SET NULL;