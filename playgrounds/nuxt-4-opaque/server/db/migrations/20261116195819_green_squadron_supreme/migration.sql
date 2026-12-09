CREATE TABLE "posts" (
	"id" text PRIMARY KEY,
	"title" text NOT NULL,
	"author" text NOT NULL,
	"status" text NOT NULL,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "roles" (
	"name" text PRIMARY KEY,
	"entries" text[] NOT NULL
);
--> statement-breakpoint
CREATE TABLE "statements" (
	"kind" text,
	"subject" text,
	"value" text,
	"place" text DEFAULT '/',
	"expires_at" bigint,
	CONSTRAINT "statements_pkey" PRIMARY KEY("kind","subject","value","place")
);
--> statement-breakpoint
CREATE INDEX "statements_subject" ON "statements" ("subject","place");