ALTER TABLE "sessions" ADD COLUMN "version" bigint;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "absolute_expires_at" bigint;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "idle_expires_at" bigint;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "issued_at" bigint;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "token_expires_at" bigint;