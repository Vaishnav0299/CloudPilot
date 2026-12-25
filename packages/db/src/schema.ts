import { sql } from 'drizzle-orm';
import type {
  IacApprovalState, IacEngine, IacEnvironment, IacExecutionMode, IacLogLevel, IacLogStage,
  IacPlanIdentity, IacPlanState, IacPlanSummary, IacRetentionPolicy, IacRetirementStatus, IacStateBackend, IacVariables,
  SecurityPolicy, SecurityScenario, SecurityIdentity, SecurityKind, SecurityCheck, FindingState, Severity,
  AlertState, Observation, Scenario, RuleKind, BudgetInput, CostLine, Currency, ActionName, ActionParams, OperationPreview, OperationState, OperationPolicy, Protection,
  CloudAccountStatus,
  CloudResourceKind,
  CloudResourceStatus,
  ProviderCapabilities,
  ProviderId,
  ServiceScopeSummary,
} from '@cloudpilot/shared';
import {
  date, numeric, unique, type AnyPgColumn, foreignKey, primaryKey, serial,
  boolean,
  customType,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

export const user = pgTable('user', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  email: text('email').notNull().unique(),
  emailVerified: boolean('email_verified').notNull().default(false),
  image: text('image'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const session = pgTable(
  'session',
  {
    id: text('id').primaryKey(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    token: text('token').notNull().unique(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
    ipAddress: text('ip_address'),
    userAgent: text('user_agent'),
    userId: text('user_id')
      .notNull()
      .references(() => user.id, { onDelete: 'cascade' }),
    activeOrganizationId: text('active_organization_id'),
  },
  (table) => [index('session_user_id_idx').on(table.userId)],
);

export const account = pgTable(
  'account',
  {
    id: text('id').primaryKey(),
    accountId: text('account_id').notNull(),
    providerId: text('provider_id').notNull(),
    userId: text('user_id')
      .notNull()
      .references(() => user.id, { onDelete: 'cascade' }),
    accessToken: text('access_token'),
    refreshToken: text('refresh_token'),
    idToken: text('id_token'),
    accessTokenExpiresAt: timestamp('access_token_expires_at', { withTimezone: true }),
    refreshTokenExpiresAt: timestamp('refresh_token_expires_at', { withTimezone: true }),
    scope: text('scope'),
    password: text('password'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('account_user_id_idx').on(table.userId)],
);

export const verification = pgTable('verification', {
  id: text('id').primaryKey(),
  identifier: text('identifier').notNull(),
  value: text('value').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const workspaces = pgTable('workspaces', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  slug: text('slug').notNull().unique(),
  logo: text('logo'),
  metadata: text('metadata'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }),
});

export const memberships = pgTable(
  'memberships',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    userId: text('user_id')
      .notNull()
      .references(() => user.id, { onDelete: 'cascade' }),
    role: text('role').notNull().default('viewer'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('memberships_workspace_user_uidx').on(table.workspaceId, table.userId),
    index('memberships_user_id_idx').on(table.userId),
  ],
);

export const invitations = pgTable(
  'invitations',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    email: text('email').notNull(),
    role: text('role').notNull(),
    status: text('status').notNull().default('pending'),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    inviterId: text('inviter_id')
      .notNull()
      .references(() => user.id, { onDelete: 'cascade' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('invitations_workspace_id_idx').on(table.workspaceId)],
);

export const cloudAccounts = pgTable(
  'cloud_accounts',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    providerId: text('provider_id').$type<ProviderId>().notNull(),
    displayName: text('display_name').notNull(),
    externalAccountId: text('external_account_id').notNull(),
    status: text('status').$type<CloudAccountStatus>().notNull().default('connected'),
    secretRef: text('secret_ref').notNull(),
    capabilities: jsonb('capabilities').$type<ProviderCapabilities>().notNull(),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    credentialVersion: integer('credential_version').notNull().default(1),
    scopeStatuses: jsonb('scope_statuses').$type<ServiceScopeSummary[]>().notNull().default([]),
    lastSyncedAt: timestamp('last_synced_at', { withTimezone: true }),
    lastSyncStatus: text('last_sync_status').$type<'succeeded' | 'failed'>(),
    lastErrorCode: text('last_error_code'),
    lastErrorMessage: text('last_error_message'),
    /** Set when a person disconnected the account but its IaC state is kept. */
    detachedAt: timestamp('detached_at', { withTimezone: true }),
    createdBy: text('created_by').references(() => user.id, { onDelete: 'set null' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('account_workspace_id').on(table.workspaceId, table.id),
    uniqueIndex('cloud_accounts_workspace_provider_external_uidx').on(
      table.workspaceId,
      table.providerId,
      table.externalAccountId,
    ),
    index('cloud_accounts_workspace_id_idx').on(table.workspaceId),
  ],
);

export const cloudResources = pgTable(
  'cloud_resources',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    cloudAccountId: text('cloud_account_id')
      .notNull()
      .references(() => cloudAccounts.id, { onDelete: 'cascade' }),
    providerId: text('provider_id').$type<ProviderId>().notNull(),
    externalId: text('external_id').notNull(),
    kind: text('kind').$type<CloudResourceKind>().notNull(),
    providerResourceType: text('provider_resource_type'),
    parentExternalId: text('parent_external_id'),
    scopeKey: text('scope_key'),
    name: text('name').notNull(),
    region: text('region').notNull(),
    status: text('status').$type<CloudResourceStatus>().notNull(),
    tags: jsonb('tags').$type<Record<string, string>>().notNull().default({}),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('resource_workspace_account_id').on(table.workspaceId, table.cloudAccountId, table.id),
    uniqueIndex('cloud_resources_account_external_uidx').on(
      table.cloudAccountId,
      table.externalId,
    ),
    index('cloud_resources_workspace_kind_status_idx').on(
      table.workspaceId,
      table.kind,
      table.status,
    ),
    index('cloud_resources_account_scope_idx').on(table.cloudAccountId, table.scopeKey),
    index('cloud_resources_workspace_provider_type_idx').on(
      table.workspaceId,
      table.providerId,
      table.providerResourceType,
    ),
  ],
);

export const syncRuns = pgTable(
  'sync_runs',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    cloudAccountId: text('cloud_account_id')
      .notNull()
      .references(() => cloudAccounts.id, { onDelete: 'cascade' }),
    jobId: text('job_id'),
    trigger: text('trigger').$type<'onboarding' | 'manual' | 'scheduled'>().notNull(),
    status: text('status')
      .$type<'queued' | 'running' | 'succeeded' | 'failed'>()
      .notNull()
      .default('queued'),
    discoveredCount: integer('discovered_count').notNull().default(0),
    createdCount: integer('created_count').notNull().default(0),
    updatedCount: integer('updated_count').notNull().default(0),
    deletedCount: integer('deleted_count').notNull().default(0),
    errorCode: text('error_code'),
    errorMessage: text('error_message'),
    credentialVersion: integer('credential_version').notNull().default(1),
    serviceResults: jsonb('service_results').$type<ServiceScopeSummary[]>().notNull().default([]),
    correlationId: text('correlation_id').notNull(),
    triggeredBy: text('triggered_by').references(() => user.id, { onDelete: 'set null' }),
    startedAt: timestamp('started_at', { withTimezone: true }),
    finishedAt: timestamp('finished_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('sync_runs_workspace_created_idx').on(table.workspaceId, table.createdAt),
    index('sync_runs_account_created_idx').on(table.cloudAccountId, table.createdAt),
  ],
);

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id').references(() => workspaces.id, { onDelete: 'cascade' }),
    actorUserId: text('actor_user_id').references(() => user.id, { onDelete: 'set null' }),
    actorRole: text('actor_role'),
    action: text('action').notNull(),
    targetType: text('target_type').notNull(),
    targetId: text('target_id'),
    outcome: text('outcome').$type<'success' | 'denied' | 'failure'>().notNull(),
    ipAddress: text('ip_address'),
    userAgent: text('user_agent'),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('audit_logs_workspace_created_idx').on(table.workspaceId, table.createdAt),
  ],
);

export const idempotencyKeys = pgTable(
  'idempotency_keys',
  {
    id: text('id').primaryKey(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    key: text('key').notNull(),
    method: text('method').notNull(),
    path: text('path').notNull(),
    requestHash: text('request_hash').notNull(),
    statusCode: integer('status_code').notNull(),
    responseBody: jsonb('response_body').$type<unknown>().notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  },
  (table) => [
    uniqueIndex('idempotency_keys_scope_uidx').on(
      table.workspaceId,
      table.method,
      table.path,
      table.key,
    ),
  ],
);


// Composite foreign keys make the workspace part of every management lookup.
const workspaceKey = () => text('workspace_id').notNull().references(() => workspaces.id, { onDelete: 'cascade' });
const created = () => timestamp('created_at', { withTimezone: true }).defaultNow().notNull();
const scopedAccount = () => ({ workspaceId: workspaceKey(), accountId: text('account_id').notNull() });
const scopedResource = () => ({ ...scopedAccount(), resourceId: text('resource_id').notNull() });
type TextKey = AnyPgColumn;
const accountFK = (t: { workspaceId: TextKey; accountId: TextKey }) => foreignKey({
  columns: [t.workspaceId, t.accountId], foreignColumns: [cloudAccounts.workspaceId, cloudAccounts.id],
}).onDelete('cascade');
const resourceFK = (t: { workspaceId: TextKey; accountId: TextKey; resourceId: TextKey }) => foreignKey({
  columns: [t.workspaceId, t.accountId, t.resourceId],
  foreignColumns: [cloudResources.workspaceId, cloudResources.cloudAccountId, cloudResources.id],
}).onDelete('cascade');

export const accountCredentialRefs = pgTable('account_credential_refs', {
  ...scopedAccount(), secretRef: text('secret_ref'), version: integer('version').notNull(),
  inventoryVersion: integer('inventory_version').notNull(), enabled: boolean('enabled').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
}, t => [primaryKey({ columns: [t.workspaceId, t.accountId] }), accountFK(t)]);

export const operationPolicies = pgTable('operation_policies', {
  workspaceId: workspaceKey().primaryKey(), policy: jsonb('policy').$type<OperationPolicy>().notNull(),
  revision: text('revision').notNull(),
});
export const resourceProtections = pgTable('resource_protections', {
  ...scopedResource(), protection: jsonb('protection').$type<Protection>().notNull(), revision: text('revision').notNull(),
}, t => [primaryKey({ columns: [t.workspaceId, t.resourceId] }), resourceFK(t)]);
export const resourceDependencies = pgTable('resource_dependencies', {
  ...scopedResource(), dependencyId: text('dependency_id').notNull(),
}, t => [
  primaryKey({ columns: [t.workspaceId, t.resourceId, t.dependencyId] }), resourceFK(t),
  foreignKey({ columns: [t.workspaceId, t.accountId, t.dependencyId],
    foreignColumns: [cloudResources.workspaceId, cloudResources.cloudAccountId, cloudResources.id] }).onDelete('cascade'),
]);

export const resourceOperations = pgTable('resource_operations', {
  id: text('id').primaryKey(), ...scopedResource(), provider: text('provider').notNull(),
  resourceName: text('resource_name').notNull(), requestedBy: text('requested_by').notNull().references(() => user.id),
  action: text('action').$type<ActionName>().notNull(), params: jsonb('params').$type<ActionParams>().notNull(),
  preview: jsonb('preview').$type<OperationPreview>().notNull(),
  status: text('status').$type<OperationState>().notNull(), errorCode: text('error_code'),
  requestHash: text('request_hash').notNull(), idempotencyKey: text('idempotency_key').notNull(),
  costConfirmed: boolean('cost_confirmed').notNull(), credentialVersion: integer('credential_version').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  createdAt: created(), updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
}, t => [
  accountFK(t), resourceFK(t), uniqueIndex('op_workspace_id').on(t.workspaceId, t.id),
  uniqueIndex('op_request_key').on(t.workspaceId, t.requestedBy, t.idempotencyKey),
  index('op_workspace_history').on(t.workspaceId, t.createdAt), index('op_resource_history').on(t.resourceId, t.createdAt),
  index('op_status_age').on(t.status, t.updatedAt),
]);

const child = () => ({ workspaceId: workspaceKey(), operationId: text('operation_id').notNull() });
const operationFK = (t: { workspaceId: TextKey; operationId: TextKey }) => foreignKey({
  columns: [t.workspaceId, t.operationId], foreignColumns: [resourceOperations.workspaceId, resourceOperations.id],
}).onDelete('cascade');
export const operationEvents = pgTable('operation_events', {
  ...child(), id: serial('id').primaryKey(), status: text('status').$type<OperationState>().notNull(),
  actor: text('actor'), code: text('code'), createdAt: created(),
}, t => [operationFK(t), index('operation_events_order').on(t.operationId, t.id)]);
export const operationAttempts = pgTable('operation_attempts', {
  ...child(), id: serial('id').primaryKey(), phase: text('phase').notNull(),
  result: text('result').notNull(), createdAt: created(),
}, t => [operationFK(t), index('operation_attempts_order').on(t.operationId, t.id)]);
export const operationApprovals = pgTable('operation_approvals', {
  ...child(), actor: text('actor').notNull().references(() => user.id),
  fingerprint: text('fingerprint').notNull(), decision: text('decision').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(), createdAt: created(),
}, t => [operationFK(t), primaryKey({ columns: [t.operationId] })]);
export const resourceLocks = pgTable('resource_locks', {
  ...scopedResource(), operationId: text('operation_id').notNull(), createdAt: created(),
}, t => [resourceFK(t), operationFK(t), primaryKey({ columns: [t.workspaceId, t.resourceId] }),
  uniqueIndex('op_account_limit').on(t.workspaceId, t.accountId), uniqueIndex('op_lock_owner').on(t.operationId)]);
export const resourceSnapshots = pgTable('resource_snapshots', {
  ...scopedResource(), operationId: text('operation_id').notNull(), createdAt: created(),
  configuration: jsonb('configuration').$type<Record<string, unknown>>().notNull(),
}, t => [resourceFK(t), operationFK(t), primaryKey({ columns: [t.operationId] }),
  index('op_snapshot_resource').on(t.resourceId, t.createdAt)]);
export const operationOutbox = pgTable('operation_outbox', {
  ...child(), attempts: integer('attempts').notNull().default(0), dead: boolean('dead').notNull().default(false),
  nextAt: timestamp('next_at', { withTimezone: true }).notNull().defaultNow(),
}, t => [operationFK(t), primaryKey({ columns: [t.operationId] }), index('op_delivery_due').on(t.dead, t.nextAt)]);


// Financial history belongs to the payer. Disconnecting inventory removes only its mapping.
const money = (name: string) => numeric(name, { precision: 38, scale: 9 });
const denomination = () => text('currency').$type<Currency>().notNull();
const key = () => text('id').primaryKey();
const payerKey = () => ({ workspaceId: workspaceKey(), billingId: text('billing_id').notNull() });
const payerFK = (t: { workspaceId: TextKey; billingId: TextKey }) => foreignKey({
  columns: [t.workspaceId, t.billingId], foreignColumns: [billingAccounts.workspaceId, billingAccounts.id],
});
export const billingAccounts = pgTable('billing_accounts', {
  id: key(), workspaceId: workspaceKey(), provider: text('provider').$type<ProviderId>().notNull(),
  payer: text('payer').notNull(), currency: denomination(), createdAt: created(),
}, t => [unique('billing_owner').on(t.workspaceId,t.id),
  unique('billing_payer').on(t.workspaceId,t.provider,t.payer)]).enableRLS();
export const billingSources = pgTable('billing_sources', {
  ...payerKey(), refreshHours: integer('refresh_hours').notNull(), nextAt: timestamp('next_at',{withTimezone:true}).notNull(),
  credentialVersion: integer('credential_version').notNull().default(1), secretRef: text('secret_ref'),
  lastSuccess: timestamp('last_success',{withTimezone:true}), coverageStart: date('coverage_start'),
  coverageEnd: date('coverage_end'), status: text('status').notNull().default('queued'),
}, t => [payerFK(t), primaryKey({columns:[t.workspaceId,t.billingId]}),index('billing_due').on(t.nextAt)]).enableRLS();
export const billingMappings = pgTable('billing_mappings', {
  ...payerKey(), accountId: text('account_id').notNull(),
}, t => [payerFK(t),accountFK(t),primaryKey({columns:[t.workspaceId,t.accountId]})]).enableRLS();
export const billingRuns = pgTable('billing_sync_runs', {
  ...payerKey(), id: key(), trigger: text('trigger').notNull(), status: text('status').notNull().default('queued'),
  start: date('start').notNull(), end: date('end').notNull(), credentialVersion: integer('credential_version').notNull(),
  pages: integer('pages').notNull().default(0), cursor: text('cursor'), claim: text('claim'),
  attempts: integer('attempts').notNull().default(0), error: text('error'), createdAt: created(),
  heartbeat: timestamp('heartbeat',{withTimezone:true}).notNull().defaultNow(),
}, t => [payerFK(t),unique('billing_run_key').on(t.workspaceId,t.billingId,t.id),
  index('billing_queue').on(t.status,t.heartbeat), index('billing_history').on(t.workspaceId,t.billingId,t.createdAt),
  uniqueIndex('billing_active').on(t.billingId).where(sql`status in ('queued','running')`)]).enableRLS();
const runKey = () => ({...payerKey(), runId: text('run_id').notNull()});
const runFK = (t: {workspaceId:TextKey;billingId:TextKey;runId:TextKey}) => foreignKey({
  columns:[t.workspaceId,t.billingId,t.runId],foreignColumns:[billingRuns.workspaceId,billingRuns.billingId,billingRuns.id],
});
const measures = () => ({currency:denomination(), billed: money('billed').notNull(), effective: money('effective'), list: money('list')});
export const costRecords = pgTable('cost_records', {
  ...runKey(), ...measures(), sourceId: text('source_id').notNull(),
  chargeStart: date('charge_start').notNull(), chargeEnd: date('charge_end').notNull(),
  periodStart: date('period_start').notNull(), periodEnd: date('period_end').notNull(),
  category: text('category').$type<CostLine['category']>().notNull(), estimated: boolean('estimated').notNull(),
  service: text('service').notNull(), project: text('project'), region: text('region'), resource: text('resource'),
  environment: text('environment'), tags: jsonb('tags').$type<Record<string,string>>().notNull(),
  quantity: money('quantity'), unit: text('unit'), invoiceId: text('invoice_id'), commitmentId: text('commitment_id'),
}, t => [runFK(t),primaryKey({columns:[t.runId,t.sourceId]}),
  index('billing_cost_dates').on(t.workspaceId,t.chargeStart,t.billingId,t.runId),
  index('billing_services').on(t.workspaceId,t.service,t.chargeStart)]).enableRLS();
// Each published day selects exactly one complete immutable revision.
export const billingDaily = pgTable('billing_daily', {
  ...runKey(), ...measures(), day: date('day').notNull(), estimated: boolean('estimated').notNull(),
}, t => [runFK(t), primaryKey({columns:[t.workspaceId,t.billingId,t.day]})]).enableRLS();
export const billingSettings = pgTable('billing_settings', {
  workspaceId: workspaceKey().primaryKey(), currency: denomination(),
}).enableRLS();
export const exchangeRates = pgTable('exchange_rates', {
  workspaceId: workspaceKey(), date: date('date').notNull(), source: text('source').$type<Currency>().notNull(),
  target: text('target').$type<Currency>().notNull(), rate: money('rate').notNull(),
  provenance: text('provenance').notNull(), createdAt: created(),
}, t => [primaryKey({columns:[t.workspaceId,t.date,t.source,t.target]})]).enableRLS();
export const budgets = pgTable('budgets', {
  workspaceId: workspaceKey(), id: key(), name:text('name').notNull(), currency:denomination(),
  limit:money('limit').notNull(), scope:text('scope').$type<BudgetInput['scope']>().notNull(),
  target:text('target'), targetAccount:text('target_account'), start:date('start'), end:date('end'), thresholds:jsonb('thresholds').$type<number[]>().notNull(),
  createdAt:created(),
}, t => [unique('budget_owner').on(t.workspaceId,t.id),
  foreignKey({columns:[t.workspaceId,t.targetAccount],foreignColumns:[billingAccounts.workspaceId,billingAccounts.id]})]).enableRLS();
const evaluationKey = () => ({workspaceId:workspaceKey(),budgetId:text('budget_id').notNull(),
  start:date('start').notNull(),end:date('end').notNull(),spent:money('spent'),createdAt:created()});
const budgetFK = (t:{workspaceId:TextKey;budgetId:TextKey}) => foreignKey({
  columns:[t.workspaceId,t.budgetId],foreignColumns:[budgets.workspaceId,budgets.id],
});
export const budgetEvaluations = pgTable('budget_evaluations',{
  ...evaluationKey(),id:serial('id').primaryKey(),reason:text('reason'),estimated:boolean('estimated').notNull(),
},t=>[budgetFK(t),index('budget_history').on(t.workspaceId,t.budgetId,t.id)]).enableRLS();
export const budgetAlerts = pgTable('budget_alerts',{
  ...evaluationKey(),id:key(),threshold:integer('threshold').notNull(),delivery:text('delivery').notNull().default('delivered'),
  readAt:timestamp('read_at',{withTimezone:true}),
},t=>[budgetFK(t),unique('budget_once').on(t.workspaceId,t.budgetId,t.start,t.threshold)]).enableRLS();

// Reserved financial entities. No import, delivery or recommendation is enabled by these tables.
export const billingInvoices = pgTable('billing_invoices',{
  ...payerKey(), externalId:text('external_id').notNull(),currency:denomination(),total:money('total').notNull(),
  start:date('start').notNull(),end:date('end').notNull(),finalized:boolean('finalized').notNull(),
},t=>[payerFK(t),primaryKey({columns:[t.billingId,t.externalId]})]).enableRLS();
export const billingCredits = pgTable('billing_credits',{
  ...payerKey(),externalId:text('external_id').notNull(),currency:denomination(),balance:money('balance'),
  expires:date('expires'),kind:text('kind').notNull(),source:text('source').notNull(),
},t=>[payerFK(t),primaryKey({columns:[t.billingId,t.externalId]})]).enableRLS();
const financialEntity = () => ({workspaceId:workspaceKey(),id:key(),createdAt:created()});
export const costForecasts = pgTable('cost_forecasts',{...financialEntity(),currency:denomination(),
  amount:money('amount').notNull(),method:text('method').notNull(),start:date('start').notNull(),end:date('end').notNull()}).enableRLS();
export const costAnomalies = pgTable('cost_anomalies',{...financialEntity(),currency:denomination(),
  delta:money('delta').notNull(),status:text('status').notNull(),day:date('day').notNull()}).enableRLS();
export const recommendations = pgTable('cost_recommendations',{...financialEntity(),resource:text('resource').notNull(),
  currency:denomination(),savings:money('savings'),evidence:jsonb('evidence').notNull(),status:text('status').notNull()}).enableRLS();
export const allocationRules = pgTable('allocation_rules',{...financialEntity(),version:integer('version').notNull(),
  rule:jsonb('rule').notNull(),name:text('name').notNull()},t=>[unique('allocation_version').on(t.workspaceId,t.name,t.version)]).enableRLS();
export const notificationChannels = pgTable('notification_channels',{...financialEntity(),
  kind:text('kind').notNull(),secretRef:text('secret_ref'),enabled:boolean('enabled').notNull().default(false)}).enableRLS();


// Monitoring sources carry the versioned metric definitions. A collection row holds one bounded sample.
export const monitoringSources=pgTable('monitoring_sources',{
  workspaceId:workspaceKey(),kind:text('kind').notNull(),
  definitions:jsonb('definitions').$type<Record<string,{name:string;unit:string}>>().notNull(),
},t=>[primaryKey({columns:[t.workspaceId,t.kind]})]).enableRLS();
const instant=(name:string)=>timestamp(name,{withTimezone:true});
export const monitoringTargets=pgTable('monitoring_targets',{
  ...financialEntity(), kind:text('kind').$type<'mock'|'http'>().notNull(),
  accountId:text('account_id'),resourceId:text('resource_id'), externalResource:text('external_resource'), externalAccount:text('external_account'),
  label:text('label').notNull(),interval:integer('interval_seconds').notNull(),scenario:text('scenario').$type<Scenario>().default('normal').notNull(),
  enabled:boolean('enabled').default(true).notNull(),revision:integer('revision').notNull().default(1),
  nextAt:instant('next_at').notNull().defaultNow(),lastRequest:instant('last_request'),lastSample:instant('last_sample'),
  status:text('status').notNull().default('missing'),failures:integer('failures').notNull().default(0),
},t=>[unique('monitor_target_key').on(t.workspaceId,t.id),resourceFK(t),
  foreignKey({columns:[t.workspaceId,t.kind],foreignColumns:[monitoringSources.workspaceId,monitoringSources.kind]}),
  unique('monitor_one_resource').on(t.workspaceId,t.resourceId),index('monitor_due').on(t.enabled,t.nextAt)]).enableRLS();
const monitorKey=()=>({workspaceId:workspaceKey(),targetId:text('target_id').notNull()});
const targetFK=(t:{workspaceId:TextKey;targetId:TextKey})=>foreignKey({
  columns:[t.workspaceId,t.targetId],foreignColumns:[monitoringTargets.workspaceId,monitoringTargets.id]
}).onDelete('cascade');
export const monitoringRuns=pgTable('monitoring_runs',{
  ...monitorKey(),id:key(),createdAt:created(),revision:integer('revision').notNull(),state:text('state').notNull().default('queued'),
  claim:text('claim'),attempts:integer('attempts').notNull().default(0),heartbeat:instant('heartbeat').notNull().defaultNow(),
  observedAt:instant('observed_at'),sample:jsonb('sample').$type<Observation>(),duration:integer('duration_ms'),
},t=>[targetFK(t),unique('monitor_run_key').on(t.workspaceId,t.targetId,t.id),
  unique('monitor_sample_time').on(t.workspaceId,t.targetId,t.observedAt),
  uniqueIndex('monitor_active').on(t.targetId).where(sql`state in ('queued','running')`),
  index('monitor_history').on(t.workspaceId,t.targetId,t.createdAt),index('monitor_work').on(t.state,t.heartbeat)]).enableRLS();
export const uptimeMonitors=pgTable('uptime_monitors',{
  ...monitorKey(),origin:text('origin').notNull(),timeout:integer('timeout_ms').notNull(),expected:integer('expected').notNull(),
},t=>[targetFK(t),primaryKey({columns:[t.workspaceId,t.targetId]}),unique('monitor_origin').on(t.workspaceId,t.origin)]).enableRLS();
export const uptimeResults=pgTable('uptime_check_results',{
  ...monitorKey(),runId:text('run_id').primaryKey(),code:integer('code'),latency:integer('latency_ms'),
  available:boolean('available').notNull(),recovered:boolean('recovered').notNull(),createdAt:created(),
},t=>[foreignKey({columns:[t.workspaceId,t.targetId,t.runId],
  foreignColumns:[monitoringRuns.workspaceId,monitoringRuns.targetId,monitoringRuns.id]}).onDelete('cascade')]).enableRLS();
export const alertRules=pgTable('monitoring_alert_rules',{
  ...monitorKey(),id:key(),kind:text('kind').$type<RuleKind>().notNull(),threshold:integer('threshold').notNull(),
  consecutive:integer('consecutive').notNull(),createdAt:created(),
},t=>[targetFK(t),unique('monitor_rule_key').on(t.workspaceId,t.id),
  unique('monitor_target_rule').on(t.targetId,t.kind)]).enableRLS();
const alertKey=()=>({workspaceId:workspaceKey(),ruleId:text('rule_id').notNull()});
const ruleFK=(t:{workspaceId:TextKey;ruleId:TextKey})=>foreignKey({
  columns:[t.workspaceId,t.ruleId],foreignColumns:[alertRules.workspaceId,alertRules.id],
}).onDelete('cascade');
export const alertInstances=pgTable('monitoring_alert_instances',{
  ...alertKey(),state:text('state').$type<AlertState>().notNull(),breaches:integer('breaches').notNull(),
  lastEvent:text('last_event').notNull(),updatedAt:instant('updated_at').notNull(),episode:integer('episode').notNull(),
},t=>[ruleFK(t),primaryKey({columns:[t.workspaceId,t.ruleId]})]).enableRLS();
export const monitoringNotifications=pgTable('monitoring_notifications',{
  ...alertKey(),id:key(),episode:integer('episode').notNull(),event:text('event').notNull(),createdAt:created(),
  delivery:text('delivery').notNull().default('delivered'),readAt:instant('read_at'),
},t=>[ruleFK(t),unique('monitor_event_once').on(t.ruleId,t.episode,t.event),
  index('monitor_feed').on(t.workspaceId,t.createdAt)]).enableRLS();
export const maintenanceWindows=pgTable('maintenance_windows',{
  ...monitorKey(),start:instant('start').notNull(),end:instant('end').notNull(),
},t=>[targetFK(t),primaryKey({columns:[t.workspaceId,t.targetId]})]).enableRLS();


// The rule catalog is public to trusted services only. Every assessment record is tenant-bound.
export const securityRulesTable=pgTable('security_rules',{
 id:text('id').notNull(),version:integer('version').notNull(),title:text('title').notNull(),control:text('control').notNull(),
},t=>[primaryKey({columns:[t.id,t.version]})]).enableRLS();
export const securityPolicies=pgTable('security_policies',{
 workspaceId:workspaceKey(),version:integer('version').notNull(),policy:jsonb('policy').$type<SecurityPolicy>().notNull(),actor:text('actor'),createdAt:created(),
},t=>[primaryKey({columns:[t.workspaceId,t.version]})]).enableRLS();
export const securitySources=pgTable('security_sources',{
 ...scopedAccount(),hours:integer('hours').default(0).notNull(),scenario:text('scenario').$type<SecurityScenario>().notNull().default('mixed'),
 nextAt:instant('next_at'),lastRequest:instant('last_request'),
},t=>[accountFK(t),primaryKey({columns:[t.workspaceId,t.accountId]}),index('security_due').on(t.nextAt)]).enableRLS();
export const securityRuns=pgTable('security_runs',{
 provenance:jsonb('provenance').$type<import('@cloudpilot/shared').SecurityProvenance>(),
 ...scopedAccount(),id:key(),createdAt:created(),trigger:text('trigger').notNull(),scenario:text('scenario').$type<SecurityScenario>().notNull(),
 revision:integer('revision').notNull(),policyVersion:integer('policy_version').notNull(),state:text('state').notNull().default('queued'),
 claim:text('claim'),heartbeat:instant('heartbeat').notNull().defaultNow(),attempts:integer('attempts').notNull().default(0),
 finishedAt:instant('finished_at'),reason:text('reason'),identities:jsonb('identities').$type<SecurityIdentity[]>().notNull().default([]),
},t=>[
 foreignKey({columns:[t.workspaceId,t.accountId],foreignColumns:[securitySources.workspaceId,securitySources.accountId]}).onDelete('cascade'),
 foreignKey({columns:[t.workspaceId,t.policyVersion],foreignColumns:[securityPolicies.workspaceId,securityPolicies.version]}),
 unique('security_run_scope').on(t.workspaceId,t.accountId,t.id),
 uniqueIndex('security_active_account').on(t.workspaceId,t.accountId).where(sql`state in ('queued','running')`),
 uniqueIndex('security_workspace_claim').on(t.workspaceId).where(sql`state='running'`),
 index('security_runs_ready').on(t.state,t.heartbeat),index('security_runs_history').on(t.workspaceId,t.accountId,t.createdAt),
]).enableRLS();
const securityRunFK=(t:{workspaceId:TextKey;accountId:TextKey;runId:TextKey})=>foreignKey({
 columns:[t.workspaceId,t.accountId,t.runId],foreignColumns:[securityRuns.workspaceId,securityRuns.accountId,securityRuns.id]
}).onDelete('cascade');
const assessed=()=>({...scopedAccount(),runId:text('run_id').notNull(),resourceId:text('resource_id'),kind:text('kind').$type<SecurityKind>().notNull(),
 fingerprint:text('fingerprint').notNull(),ruleId:text('rule_id').notNull(),ruleVersion:integer('rule_version').notNull(),
 check:jsonb('result').$type<SecurityCheck>().notNull(),evaluatedAt:instant('evaluated_at').notNull()});
const ruleFKSecurity=(t:{ruleId:TextKey;ruleVersion:TextKey})=>foreignKey({columns:[t.ruleId,t.ruleVersion],foreignColumns:[securityRulesTable.id,securityRulesTable.version]});
export const securityControls=pgTable('security_control_results',assessed(),t=>[
 securityRunFK(t),ruleFKSecurity(t),resourceFK(t),primaryKey({columns:[t.runId,t.fingerprint]}),index('security_result_scope').on(t.workspaceId,t.accountId,t.runId),
]).enableRLS();
export const securityFindings=pgTable('security_findings',{
 ...assessed(),id:key(),status:text('status').$type<FindingState>().default('open').notNull(),severity:text('severity').$type<Severity>().notNull(),
 createdAt:created(),lastDetected:instant('last_detected').notNull(),episode:integer('episode').notNull().default(1),
 operationId:text('operation_id'),
},t=>[securityRunFK(t),ruleFKSecurity(t),resourceFK(t),
 foreignKey({columns:[t.workspaceId,t.operationId],foreignColumns:[resourceOperations.workspaceId,resourceOperations.id]}),
 unique('security_finding_scope').on(t.workspaceId,t.accountId,t.id),unique('security_finding_hash').on(t.workspaceId,t.fingerprint),
 index('security_finding_filter').on(t.workspaceId,t.status,t.severity,t.lastDetected),
]).enableRLS();
const findingFK=(t:{workspaceId:TextKey;accountId:TextKey;findingId:TextKey})=>foreignKey({
 columns:[t.workspaceId,t.accountId,t.findingId],foreignColumns:[securityFindings.workspaceId,securityFindings.accountId,securityFindings.id]
}).onDelete('cascade');
export const securityEvents=pgTable('security_finding_events',{
 ...scopedAccount(),id:key(),createdAt:created(),findingId:text('finding_id'),runId:text('run_id'),event:text('event').notNull(),reason:text('reason'),actor:text('actor'),
 notify:boolean('notify').notNull().default(false),dedup:text('dedup').notNull(),readAt:instant('read_at'),
},t=>[accountFK(t),findingFK(t),securityRunFK(t),unique('security_event_dedup').on(t.workspaceId,t.dedup),
 index('security_notice_feed').on(t.workspaceId,t.notify,t.createdAt)]).enableRLS();
export const securityExceptions=pgTable('security_exceptions',{
 ...scopedAccount(),id:key(),createdAt:created(),findingId:text('finding_id').notNull(),episode:integer('episode').notNull(),
 reason:text('reason').notNull(),requester:text('requester').notNull(),approver:text('approver'),expiresAt:instant('expires_at').notNull(),
 status:text('status').notNull().default('pending'),
},t=>[findingFK(t),index('security_expiration').on(t.status,t.expiresAt),
 uniqueIndex('security_open_exception').on(t.workspaceId,t.findingId).where(sql`status in ('pending','approved')`)]).enableRLS();

// Phase 7.1 IaC foundation: plan-only, tenant-bound, RLS-enabled, zero raw credentials or state blobs.
export const iacStacks = pgTable('iac_stacks', {
  ...scopedAccount(),
  id: key(),
  name: text('name').notNull(),
  description: text('description'),
  engine: text('engine').$type<IacEngine>().notNull(),
  engineVersion: text('engine_version').notNull(),
  workingDir: text('working_dir').notNull(),
  environment: text('environment').$type<IacEnvironment>().notNull().default('development'),
  stateBackend: text('state_backend').$type<IacStateBackend>().notNull().default('pg_encrypted'),
  stateRef: text('state_ref').notNull(),
  autoApply: boolean('auto_apply').notNull().default(false),
  allowDestroy: boolean('allow_destroy').notNull().default(false),
  createdBy: text('created_by').references(() => user.id, { onDelete: 'set null' }),
  createdAt: created(),
  updatedAt: instant('updated_at').defaultNow().notNull(),
}, (t) => [
  accountFK(t),
  unique('iac_stack_scope').on(t.workspaceId, t.accountId, t.id),
  unique('iac_stack_ws_id').on(t.workspaceId, t.id),
  unique('iac_stack_ws_name').on(t.workspaceId, t.name),
  index('iac_stacks_workspace_idx').on(t.workspaceId, t.createdAt),
]).enableRLS();

export const iacStateMetadata = pgTable('iac_state_metadata', {
  ...scopedAccount(),
  stackId: text('stack_id').notNull(),
  stateRef: text('state_ref').notNull(),
  lineage: text('lineage'),
  serial: integer('serial').notNull().default(0),
  schemaVersion: integer('schema_version').notNull().default(1),
  checksumSha256: text('checksum_sha256'),
  lockedByRunId: text('locked_by_run_id'),
  lockedAt: instant('locked_at'),
  /** State was deleted on request. Plans are refused until state is imported again. */
  purgedAt: instant('purged_at'),
  updatedAt: instant('updated_at').defaultNow().notNull(),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.accountId, t.stackId],
    foreignColumns: [iacStacks.workspaceId, iacStacks.accountId, iacStacks.id],
  }).onDelete('cascade'),
  primaryKey({ columns: [t.workspaceId, t.stackId] }),
]).enableRLS();

const bytea = customType<{ data: Buffer; driverData: Uint8Array }>({
  dataType: () => 'bytea',
  toDriver: (value) => value,
  fromDriver: (value) => Buffer.from(value),
});

// Phase 7.7: each upload is a new version. A trigger in migration 0009 refuses to change the content.
export const iacSources = pgTable('iac_sources', {
  ...scopedAccount(),
  id: key(),
  stackId: text('stack_id').notNull(),
  version: integer('version').notNull(),
  sha256: text('sha256').notNull(),
  sizeBytes: integer('size_bytes').notNull(),
  fileCount: integer('file_count').notNull(),
  archive: bytea('archive').notNull(),
  uploadedBy: text('uploaded_by').references(() => user.id, { onDelete: 'set null' }),
  createdAt: created(),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.accountId, t.stackId],
    foreignColumns: [iacStacks.workspaceId, iacStacks.accountId, iacStacks.id],
  }).onDelete('cascade'),
  unique('iac_source_scope').on(t.workspaceId, t.stackId, t.id),
  unique('iac_source_version').on(t.workspaceId, t.stackId, t.version),
]).enableRLS();

export const iacPlanRuns = pgTable('iac_plan_runs', {
  ...scopedAccount(),
  id: key(),
  stackId: text('stack_id').notNull(),
  engine: text('engine').$type<IacEngine>().notNull(),
  engineVersion: text('engine_version').notNull(),
  mode: text('mode').$type<IacExecutionMode>().notNull().default('plan'),
  trigger: text('trigger').$type<'manual' | 'drift_check'>().notNull().default('manual'),
  state: text('state').$type<IacPlanState>().notNull().default('queued'),
  credentialVersion: integer('credential_version').notNull(),
  variables: jsonb('variables').$type<IacVariables>().notNull().default({}),
  /** Pinned when the plan is requested, so a later upload cannot change what runs. */
  sourceId: text('source_id'),
  sourceSha256: text('source_sha256'),
  summary: jsonb('summary').$type<IacPlanSummary>(),
  planDigest: text('plan_digest'),
  hasDestructiveChanges: boolean('has_destructive_changes').notNull().default(false),
  claim: text('claim'),
  attempts: integer('attempts').notNull().default(0),
  heartbeat: instant('heartbeat').notNull().defaultNow(),
  errorCode: text('error_code'),
  durationMs: integer('duration_ms'),
  requestedBy: text('requested_by').references(() => user.id, { onDelete: 'set null' }),
  correlationId: text('correlation_id').notNull(),
  cancelRequestedAt: instant('cancel_requested_at'),
  createdAt: created(),
  startedAt: instant('started_at'),
  finishedAt: instant('finished_at'),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.accountId, t.stackId],
    foreignColumns: [iacStacks.workspaceId, iacStacks.accountId, iacStacks.id],
  }).onDelete('cascade'),
  foreignKey({
    columns: [t.workspaceId, t.stackId, t.sourceId],
    foreignColumns: [iacSources.workspaceId, iacSources.stackId, iacSources.id],
  }).onDelete('no action'),
  unique('iac_run_scope').on(t.workspaceId, t.stackId, t.id),
  unique('iac_run_ws_id').on(t.workspaceId, t.id),
  uniqueIndex('iac_active_stack').on(t.workspaceId, t.stackId).where(sql`state in ('queued','running')`),
  index('iac_runs_ready').on(t.state, t.heartbeat),
  index('iac_runs_history').on(t.workspaceId, t.stackId, t.createdAt),
]).enableRLS();

export const iacExecutionLogs = pgTable('iac_execution_logs', {
  ...scopedAccount(),
  stackId: text('stack_id').notNull(),
  runId: text('run_id').notNull(),
  seq: integer('seq').notNull(),
  level: text('level').$type<IacLogLevel>().notNull(),
  stage: text('stage').$type<IacLogStage>().notNull(),
  message: text('message').notNull(),
  createdAt: created(),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.stackId, t.runId],
    foreignColumns: [iacPlanRuns.workspaceId, iacPlanRuns.stackId, iacPlanRuns.id],
  }).onDelete('cascade'),
  primaryKey({ columns: [t.runId, t.seq] }),
  index('iac_logs_ws_run').on(t.workspaceId, t.runId, t.seq),
]).enableRLS();

export const iacApprovals = pgTable('iac_approvals', {
  ...scopedAccount(),
  id: key(),
  stackId: text('stack_id').notNull(),
  runId: text('run_id').notNull(),
  planDigest: text('plan_digest').notNull(),
  decision: text('decision').$type<IacApprovalState>().notNull(),
  reason: text('reason').notNull(),
  actor: text('actor').references(() => user.id, { onDelete: 'set null' }),
  expiresAt: instant('expires_at').notNull(),
  createdAt: created(),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.stackId, t.runId],
    foreignColumns: [iacPlanRuns.workspaceId, iacPlanRuns.stackId, iacPlanRuns.id],
  }).onDelete('cascade'),
  unique('iac_approval_run').on(t.workspaceId, t.runId),
]).enableRLS();

// Phase 7.2: encrypted state envelopes, sanitized drift reports, and policy-as-code evaluations.
export const iacStateVersions = pgTable('iac_state_versions', {
  ...scopedAccount(),
  id: key(),
  stackId: text('stack_id').notNull(),
  runId: text('run_id'),
  serial: integer('serial').notNull(),
  lineage: text('lineage').notNull(),
  schemaVersion: integer('schema_version').notNull().default(1),
  keyId: text('key_id').notNull(),
  iv: text('iv').notNull(),
  authTag: text('auth_tag').notNull(),
  ciphertext: text('ciphertext').notNull(),
  aadHash: text('aad_hash').notNull(),
  plaintextSha256: text('plaintext_sha256').notNull(),
  ciphertextSha256: text('ciphertext_sha256').notNull(),
  createdAt: created(),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.accountId, t.stackId],
    foreignColumns: [iacStacks.workspaceId, iacStacks.accountId, iacStacks.id],
  }).onDelete('cascade'),
  foreignKey({
    columns: [t.workspaceId, t.stackId, t.runId],
    foreignColumns: [iacPlanRuns.workspaceId, iacPlanRuns.stackId, iacPlanRuns.id],
    // Retention: a run that saved state cannot be deleted on its own, only with its stack.
    // `no action` rather than `restrict`, so a cascade that removes both is still allowed.
  }).onDelete('no action'),
  unique('iac_state_ver_serial').on(t.workspaceId, t.stackId, t.serial),
  index('iac_state_ver_stack').on(t.workspaceId, t.stackId, t.createdAt),
]).enableRLS();

// Written only by the IaC worker, which alone holds state keys. Each row proves that a key still
// decrypts its canary, so the API can report real backend health without any key material.
export const iacStateKeys = pgTable('iac_state_keys', {
  keyId: text('key_id').primaryKey(),
  active: boolean('active').notNull(),
  iv: text('iv').notNull(),
  authTag: text('auth_tag').notNull(),
  ciphertext: text('ciphertext').notNull(),
  verified: boolean('verified').notNull(),
  checkedAt: instant('checked_at').notNull(),
  /** Last time any saved state was known to need this key. Backups may need it for longer. */
  lastReferencedAt: instant('last_referenced_at'),
  createdAt: created(),
}).enableRLS();

// Which read-only cloud identity plans of an account assume. Contains names, never credentials.
export const iacPlanIdentities = pgTable('iac_plan_identities', {
  ...scopedAccount(),
  identity: jsonb('identity').$type<IacPlanIdentity>().notNull(),
  updatedBy: text('updated_by').references(() => user.id, { onDelete: 'set null' }),
  updatedAt: instant('updated_at').defaultNow().notNull(),
}, (t) => [primaryKey({ columns: [t.workspaceId, t.accountId] }), accountFK(t)]).enableRLS();

export const iacRetentionPolicies = pgTable('iac_retention_policies', {
  workspaceId: workspaceKey().primaryKey(),
  policy: jsonb('policy').$type<IacRetentionPolicy>().notNull(),
  updatedBy: text('updated_by').references(() => user.id, { onDelete: 'set null' }),
  updatedAt: instant('updated_at').defaultNow().notNull(),
}).enableRLS();

// Record of state deletions. Refers only to the workspace, so it outlives the account and the stack;
// people are plain ids for the same reason.
export const iacStateRetirements = pgTable('iac_state_retirements', {
  workspaceId: workspaceKey(),
  id: key(),
  accountId: text('account_id').notNull(),
  accountName: text('account_name').notNull(),
  stackId: text('stack_id').notNull(),
  stackName: text('stack_name').notNull(),
  status: text('status').$type<IacRetirementStatus>().notNull().default('pending'),
  reason: text('reason').notNull(),
  serials: jsonb('serials').$type<number[]>().notNull(),
  keyIds: jsonb('key_ids').$type<string[]>().notNull(),
  requestedBy: text('requested_by').notNull(),
  requestedAt: created(),
  authorizedBy: text('authorized_by'),
  authorizedAt: instant('authorized_at'),
  authorizationReason: text('authorization_reason'),
  cancelledBy: text('cancelled_by'),
  cancelledAt: instant('cancelled_at'),
  executeAfter: instant('execute_after').notNull(),
  /** Why the last attempt did not delete anything. */
  blockedBy: text('blocked_by'),
  purgedAt: instant('purged_at'),
  /** Until then, backups and replicas can still contain the deleted state. */
  backupsExpireAt: instant('backups_expire_at'),
}, (t) => [
  uniqueIndex('iac_open_retirement').on(t.workspaceId, t.stackId).where(sql`status in ('pending','approved')`),
  index('iac_retirement_due').on(t.status, t.executeAfter),
]).enableRLS();

export const iacDriftReports = pgTable('iac_drift_reports', {
  ...scopedAccount(),
  id: key(),
  stackId: text('stack_id').notNull(),
  runId: text('run_id').notNull(),
  status: text('status').notNull(),
  severity: text('severity').notNull(),
  modifiedCount: integer('modified_count').notNull().default(0),
  missingCount: integer('missing_count').notNull().default(0),
  unmanagedCount: integer('unmanaged_count').notNull().default(0),
  planDigest: text('plan_digest').notNull(),
  summary: jsonb('summary').$type<Record<string, unknown>>().notNull(),
  detectedAt: created(),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.stackId, t.runId],
    foreignColumns: [iacPlanRuns.workspaceId, iacPlanRuns.stackId, iacPlanRuns.id],
  }).onDelete('cascade'),
  unique('iac_drift_run').on(t.workspaceId, t.runId),
  index('iac_drift_stack').on(t.workspaceId, t.stackId, t.detectedAt),
]).enableRLS();

export const iacPolicyEvaluations = pgTable('iac_policy_evaluations', {
  ...scopedAccount(),
  id: key(),
  stackId: text('stack_id').notNull(),
  runId: text('run_id').notNull(),
  engine: text('engine').notNull(),
  passed: boolean('passed').notNull(),
  blockingCount: integer('blocking_count').notNull().default(0),
  warningCount: integer('warning_count').notNull().default(0),
  skippedRules: jsonb('skipped_rules').$type<string[]>().notNull().default([]),
  violations: jsonb('violations').$type<Array<Record<string, unknown>>>().notNull().default([]),
  evaluatedAt: created(),
}, (t) => [
  foreignKey({
    columns: [t.workspaceId, t.stackId, t.runId],
    foreignColumns: [iacPlanRuns.workspaceId, iacPlanRuns.stackId, iacPlanRuns.id],
  }).onDelete('cascade'),
  unique('iac_policy_run').on(t.workspaceId, t.runId),
  index('iac_policy_stack').on(t.workspaceId, t.stackId, t.evaluatedAt),
]).enableRLS();

export const schema = {
  iacSources, iacPlanIdentities, iacRetentionPolicies, iacStateRetirements,
  iacStateKeys, iacStateVersions, iacDriftReports, iacPolicyEvaluations,
  iacStacks, iacStateMetadata, iacPlanRuns, iacExecutionLogs, iacApprovals,
  securityRulesTable,securityPolicies,securitySources,securityRuns,securityControls,securityFindings,securityEvents,securityExceptions,
  monitoringSources,monitoringTargets,monitoringRuns,uptimeMonitors,uptimeResults,alertRules,alertInstances,monitoringNotifications,maintenanceWindows,
  billingAccounts,billingSources,billingMappings,billingRuns,billingDaily,costRecords,billingSettings,exchangeRates,
  budgets,budgetEvaluations,budgetAlerts,billingInvoices,billingCredits,costForecasts,costAnomalies,
  recommendations,allocationRules,notificationChannels,
  accountCredentialRefs, operationPolicies, resourceProtections, resourceDependencies, resourceOperations,
  operationEvents, operationAttempts, operationApprovals, resourceLocks, resourceSnapshots, operationOutbox,
  user,
  session,
  account,
  verification,
  workspaces,
  memberships,
  invitations,
  cloudAccounts,
  cloudResources,
  syncRuns,
  auditLogs,
  idempotencyKeys,
};
