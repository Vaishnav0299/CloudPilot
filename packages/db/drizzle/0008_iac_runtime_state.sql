CREATE TABLE "iac_drift_reports" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"stack_id" text NOT NULL,
	"run_id" text NOT NULL,
	"status" text NOT NULL,
	"severity" text NOT NULL,
	"modified_count" integer DEFAULT 0 NOT NULL,
	"missing_count" integer DEFAULT 0 NOT NULL,
	"unmanaged_count" integer DEFAULT 0 NOT NULL,
	"plan_digest" text NOT NULL,
	"summary" jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_drift_run" UNIQUE("workspace_id","run_id")
);
--> statement-breakpoint
ALTER TABLE "iac_drift_reports" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_policy_evaluations" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"stack_id" text NOT NULL,
	"run_id" text NOT NULL,
	"engine" text NOT NULL,
	"passed" boolean NOT NULL,
	"blocking_count" integer DEFAULT 0 NOT NULL,
	"warning_count" integer DEFAULT 0 NOT NULL,
	"skipped_rules" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"violations" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_policy_run" UNIQUE("workspace_id","run_id")
);
--> statement-breakpoint
ALTER TABLE "iac_policy_evaluations" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_state_keys" (
	"key_id" text PRIMARY KEY NOT NULL,
	"active" boolean NOT NULL,
	"iv" text NOT NULL,
	"auth_tag" text NOT NULL,
	"ciphertext" text NOT NULL,
	"verified" boolean NOT NULL,
	"checked_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "iac_state_keys" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_state_versions" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"stack_id" text NOT NULL,
	"run_id" text,
	"serial" integer NOT NULL,
	"lineage" text NOT NULL,
	"schema_version" integer DEFAULT 1 NOT NULL,
	"key_id" text NOT NULL,
	"iv" text NOT NULL,
	"auth_tag" text NOT NULL,
	"ciphertext" text NOT NULL,
	"aad_hash" text NOT NULL,
	"plaintext_sha256" text NOT NULL,
	"ciphertext_sha256" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_state_ver_serial" UNIQUE("workspace_id","stack_id","serial")
);
--> statement-breakpoint
ALTER TABLE "iac_state_versions" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "iac_drift_reports" ADD CONSTRAINT "iac_drift_reports_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_drift_reports" ADD CONSTRAINT "iac_drift_reports_workspace_id_stack_id_run_id_iac_plan_runs_workspace_id_stack_id_id_fk" FOREIGN KEY ("workspace_id","stack_id","run_id") REFERENCES "public"."iac_plan_runs"("workspace_id","stack_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_policy_evaluations" ADD CONSTRAINT "iac_policy_evaluations_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_policy_evaluations" ADD CONSTRAINT "iac_policy_evaluations_workspace_id_stack_id_run_id_iac_plan_runs_workspace_id_stack_id_id_fk" FOREIGN KEY ("workspace_id","stack_id","run_id") REFERENCES "public"."iac_plan_runs"("workspace_id","stack_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_state_versions" ADD CONSTRAINT "iac_state_versions_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_state_versions" ADD CONSTRAINT "iac_state_versions_workspace_id_account_id_stack_id_iac_stacks_workspace_id_account_id_id_fk" FOREIGN KEY ("workspace_id","account_id","stack_id") REFERENCES "public"."iac_stacks"("workspace_id","account_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_state_versions" ADD CONSTRAINT "iac_state_versions_workspace_id_stack_id_run_id_iac_plan_runs_workspace_id_stack_id_id_fk" FOREIGN KEY ("workspace_id","stack_id","run_id") REFERENCES "public"."iac_plan_runs"("workspace_id","stack_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "iac_drift_stack" ON "iac_drift_reports" USING btree ("workspace_id","stack_id","created_at");--> statement-breakpoint
CREATE INDEX "iac_policy_stack" ON "iac_policy_evaluations" USING btree ("workspace_id","stack_id","created_at");--> statement-breakpoint
CREATE INDEX "iac_state_ver_stack" ON "iac_state_versions" USING btree ("workspace_id","stack_id","created_at");