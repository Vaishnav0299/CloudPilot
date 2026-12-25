CREATE TABLE "iac_plan_identities" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"identity" jsonb NOT NULL,
	"updated_by" text,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_plan_identities_workspace_id_account_id_pk" PRIMARY KEY("workspace_id","account_id")
);
--> statement-breakpoint
ALTER TABLE "iac_plan_identities" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_retention_policies" (
	"workspace_id" text PRIMARY KEY NOT NULL,
	"policy" jsonb NOT NULL,
	"updated_by" text,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "iac_retention_policies" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_sources" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"stack_id" text NOT NULL,
	"version" integer NOT NULL,
	"sha256" text NOT NULL,
	"size_bytes" integer NOT NULL,
	"file_count" integer NOT NULL,
	"archive" "bytea" NOT NULL,
	"uploaded_by" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_source_scope" UNIQUE("workspace_id","stack_id","id"),
	CONSTRAINT "iac_source_version" UNIQUE("workspace_id","stack_id","version")
);
--> statement-breakpoint
ALTER TABLE "iac_sources" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_state_retirements" (
	"workspace_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"account_id" text NOT NULL,
	"account_name" text NOT NULL,
	"stack_id" text NOT NULL,
	"stack_name" text NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"reason" text NOT NULL,
	"serials" jsonb NOT NULL,
	"key_ids" jsonb NOT NULL,
	"requested_by" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"authorized_by" text,
	"authorized_at" timestamp with time zone,
	"authorization_reason" text,
	"cancelled_by" text,
	"cancelled_at" timestamp with time zone,
	"execute_after" timestamp with time zone NOT NULL,
	"blocked_by" text,
	"purged_at" timestamp with time zone,
	"backups_expire_at" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "iac_state_retirements" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "cloud_accounts" ADD COLUMN "detached_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "iac_plan_runs" ADD COLUMN "source_id" text;--> statement-breakpoint
ALTER TABLE "iac_plan_runs" ADD COLUMN "source_sha256" text;--> statement-breakpoint
ALTER TABLE "iac_state_keys" ADD COLUMN "last_referenced_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "iac_state_metadata" ADD COLUMN "purged_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "iac_plan_identities" ADD CONSTRAINT "iac_plan_identities_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_plan_identities" ADD CONSTRAINT "iac_plan_identities_updated_by_user_id_fk" FOREIGN KEY ("updated_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_plan_identities" ADD CONSTRAINT "iac_plan_identities_workspace_id_account_id_cloud_accounts_workspace_id_id_fk" FOREIGN KEY ("workspace_id","account_id") REFERENCES "public"."cloud_accounts"("workspace_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_retention_policies" ADD CONSTRAINT "iac_retention_policies_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_retention_policies" ADD CONSTRAINT "iac_retention_policies_updated_by_user_id_fk" FOREIGN KEY ("updated_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_sources" ADD CONSTRAINT "iac_sources_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_sources" ADD CONSTRAINT "iac_sources_uploaded_by_user_id_fk" FOREIGN KEY ("uploaded_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_sources" ADD CONSTRAINT "iac_sources_workspace_id_account_id_stack_id_iac_stacks_workspace_id_account_id_id_fk" FOREIGN KEY ("workspace_id","account_id","stack_id") REFERENCES "public"."iac_stacks"("workspace_id","account_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_state_retirements" ADD CONSTRAINT "iac_state_retirements_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "iac_open_retirement" ON "iac_state_retirements" USING btree ("workspace_id","stack_id") WHERE status in ('pending','approved');--> statement-breakpoint
CREATE INDEX "iac_retirement_due" ON "iac_state_retirements" USING btree ("status","execute_after");--> statement-breakpoint
ALTER TABLE "iac_plan_runs" ADD CONSTRAINT "iac_plan_runs_workspace_id_stack_id_source_id_iac_sources_workspace_id_stack_id_id_fk" FOREIGN KEY ("workspace_id","stack_id","source_id") REFERENCES "public"."iac_sources"("workspace_id","stack_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE FUNCTION "iac_source_immutable"() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'iac_sources rows cannot be changed'; END $$;--> statement-breakpoint
CREATE TRIGGER "iac_source_immutable" BEFORE UPDATE OF "workspace_id","account_id","id","stack_id","version","sha256","size_bytes","file_count","archive","created_at" ON "iac_sources" FOR EACH ROW EXECUTE FUNCTION "iac_source_immutable"();
