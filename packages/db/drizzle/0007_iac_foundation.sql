CREATE TABLE "iac_stacks" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"engine" text NOT NULL,
	"engine_version" text NOT NULL,
	"working_dir" text NOT NULL,
	"environment" text DEFAULT 'development' NOT NULL,
	"state_backend" text DEFAULT 'pg_encrypted' NOT NULL,
	"state_ref" text NOT NULL,
	"auto_apply" boolean DEFAULT false NOT NULL,
	"allow_destroy" boolean DEFAULT false NOT NULL,
	"created_by" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_stack_scope" UNIQUE("workspace_id","account_id","id"),
	CONSTRAINT "iac_stack_ws_id" UNIQUE("workspace_id","id"),
	CONSTRAINT "iac_stack_ws_name" UNIQUE("workspace_id","name"),
	CONSTRAINT "iac_stacks_no_auto_apply" CHECK ("auto_apply" = false),
	CONSTRAINT "iac_stacks_no_destroy" CHECK ("allow_destroy" = false),
	CONSTRAINT "iac_stacks_engine_chk" CHECK ("engine" in ('terraform','opentofu'))
);
--> statement-breakpoint
ALTER TABLE "iac_stacks" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_state_metadata" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"stack_id" text NOT NULL,
	"state_ref" text NOT NULL,
	"lineage" text,
	"serial" integer DEFAULT 0 NOT NULL,
	"schema_version" integer DEFAULT 1 NOT NULL,
	"checksum_sha256" text,
	"locked_by_run_id" text,
	"locked_at" timestamp with time zone,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_state_metadata_workspace_id_stack_id_pk" PRIMARY KEY("workspace_id","stack_id")
);
--> statement-breakpoint
ALTER TABLE "iac_state_metadata" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_plan_runs" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"stack_id" text NOT NULL,
	"engine" text NOT NULL,
	"engine_version" text NOT NULL,
	"mode" text DEFAULT 'plan' NOT NULL,
	"trigger" text DEFAULT 'manual' NOT NULL,
	"state" text DEFAULT 'queued' NOT NULL,
	"credential_version" integer NOT NULL,
	"variables" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"summary" jsonb,
	"plan_digest" text,
	"has_destructive_changes" boolean DEFAULT false NOT NULL,
	"claim" text,
	"attempts" integer DEFAULT 0 NOT NULL,
	"heartbeat" timestamp with time zone DEFAULT now() NOT NULL,
	"error_code" text,
	"duration_ms" integer,
	"requested_by" text,
	"correlation_id" text NOT NULL,
	"cancel_requested_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone,
	CONSTRAINT "iac_run_scope" UNIQUE("workspace_id","stack_id","id"),
	CONSTRAINT "iac_run_ws_id" UNIQUE("workspace_id","id"),
	CONSTRAINT "iac_runs_plan_only_chk" CHECK ("mode" = 'plan'),
	CONSTRAINT "iac_runs_engine_chk" CHECK ("engine" in ('terraform','opentofu')),
	CONSTRAINT "iac_runs_state_chk" CHECK ("state" in ('queued','running','succeeded','failed','cancelled'))
);
--> statement-breakpoint
ALTER TABLE "iac_plan_runs" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_execution_logs" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"stack_id" text NOT NULL,
	"run_id" text NOT NULL,
	"seq" integer NOT NULL,
	"level" text NOT NULL,
	"stage" text NOT NULL,
	"message" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_execution_logs_run_id_seq_pk" PRIMARY KEY("run_id","seq")
);
--> statement-breakpoint
ALTER TABLE "iac_execution_logs" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "iac_approvals" (
	"workspace_id" text NOT NULL,
	"account_id" text NOT NULL,
	"id" text PRIMARY KEY NOT NULL,
	"stack_id" text NOT NULL,
	"run_id" text NOT NULL,
	"plan_digest" text NOT NULL,
	"decision" text NOT NULL,
	"reason" text NOT NULL,
	"actor" text,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iac_approval_run" UNIQUE("workspace_id","run_id"),
	CONSTRAINT "iac_approvals_decision_chk" CHECK ("decision" in ('pending','approved','rejected','expired'))
);
--> statement-breakpoint
ALTER TABLE "iac_approvals" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "iac_stacks" ADD CONSTRAINT "iac_stacks_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_stacks" ADD CONSTRAINT "iac_stacks_workspace_id_account_id_cloud_accounts_workspace_id_id_fk" FOREIGN KEY ("workspace_id","account_id") REFERENCES "public"."cloud_accounts"("workspace_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_stacks" ADD CONSTRAINT "iac_stacks_created_by_user_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_state_metadata" ADD CONSTRAINT "iac_state_metadata_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_state_metadata" ADD CONSTRAINT "iac_state_metadata_workspace_id_account_id_stack_id_iac_stacks_workspace_id_account_id_id_fk" FOREIGN KEY ("workspace_id","account_id","stack_id") REFERENCES "public"."iac_stacks"("workspace_id","account_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_plan_runs" ADD CONSTRAINT "iac_plan_runs_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_plan_runs" ADD CONSTRAINT "iac_plan_runs_workspace_id_account_id_stack_id_iac_stacks_workspace_id_account_id_id_fk" FOREIGN KEY ("workspace_id","account_id","stack_id") REFERENCES "public"."iac_stacks"("workspace_id","account_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_plan_runs" ADD CONSTRAINT "iac_plan_runs_requested_by_user_id_fk" FOREIGN KEY ("requested_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_execution_logs" ADD CONSTRAINT "iac_execution_logs_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_execution_logs" ADD CONSTRAINT "iac_execution_logs_workspace_id_stack_id_run_id_iac_plan_runs_workspace_id_stack_id_id_fk" FOREIGN KEY ("workspace_id","stack_id","run_id") REFERENCES "public"."iac_plan_runs"("workspace_id","stack_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_approvals" ADD CONSTRAINT "iac_approvals_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_approvals" ADD CONSTRAINT "iac_approvals_workspace_id_stack_id_run_id_iac_plan_runs_workspace_id_stack_id_id_fk" FOREIGN KEY ("workspace_id","stack_id","run_id") REFERENCES "public"."iac_plan_runs"("workspace_id","stack_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iac_approvals" ADD CONSTRAINT "iac_approvals_actor_user_id_fk" FOREIGN KEY ("actor") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "iac_stacks_workspace_idx" ON "iac_stacks" USING btree ("workspace_id","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "iac_active_stack" ON "iac_plan_runs" USING btree ("workspace_id","stack_id") WHERE state in ('queued','running');--> statement-breakpoint
CREATE INDEX "iac_runs_ready" ON "iac_plan_runs" USING btree ("state","heartbeat");--> statement-breakpoint
CREATE INDEX "iac_runs_history" ON "iac_plan_runs" USING btree ("workspace_id","stack_id","created_at");--> statement-breakpoint
CREATE INDEX "iac_logs_ws_run" ON "iac_execution_logs" USING btree ("workspace_id","run_id","seq");
