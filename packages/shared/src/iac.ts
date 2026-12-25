import { z } from 'zod';
import { AppError } from './errors.js';
import { redactString } from './redact.js';

export const IAC_ENGINES = ['terraform', 'opentofu'] as const;
export type IacEngine = (typeof IAC_ENGINES)[number];

// Phase 7.1 enforces strictly plan-only execution. Mutations remain disabled.
export const IAC_EXECUTION_MODES = ['plan'] as const;
export type IacExecutionMode = (typeof IAC_EXECUTION_MODES)[number];

export const IAC_PLAN_STATES = ['queued', 'running', 'succeeded', 'failed', 'cancelled'] as const;
export type IacPlanState = (typeof IAC_PLAN_STATES)[number];

export const IAC_APPROVAL_STATES = ['pending', 'approved', 'rejected', 'expired'] as const;
export type IacApprovalState = (typeof IAC_APPROVAL_STATES)[number];

export const IAC_STATE_BACKENDS = ['pg_encrypted', 's3', 'gcs', 'azurerm', 'openbao_ref'] as const;
export type IacStateBackend = (typeof IAC_STATE_BACKENDS)[number];

export const IAC_ENVIRONMENTS = ['development', 'staging', 'production'] as const;
export type IacEnvironment = (typeof IAC_ENVIRONMENTS)[number];

export const IAC_CHANGE_ACTIONS = ['create', 'update', 'delete', 'read', 'no-op'] as const;
export type IacChangeAction = (typeof IAC_CHANGE_ACTIONS)[number];

export const IAC_LOG_LEVELS = ['info', 'warn', 'error'] as const;
export type IacLogLevel = (typeof IAC_LOG_LEVELS)[number];

export const IAC_LOG_STAGES = [
  'validate',
  'init',
  'lock',
  'plan',
  'parse',
  'unlock',
  'cancel',
  'audit',
] as const;
export type IacLogStage = (typeof IAC_LOG_STAGES)[number];

export const IAC_MAX_LOGS = 200;
export const IAC_MAX_LOG_MESSAGE = 1000;
export const IAC_MAX_RESOURCE_CHANGES = 200;

const SAFE_ID = /^[a-zA-Z0-9_-]{1,128}$/;
const SAFE_SEMVER = /^\d+\.\d+\.\d+$/;
const SENSITIVE_VAR_KEY =
  /(secret|token|password|passphrase|api_?key|access_?key|private_?key|credential|auth|cookie|session|bearer)/i;
const SAFE_WORKDIR_PART = /^[a-zA-Z0-9._-]+$/;

export function isSafeWorkingDir(dir: string): boolean {
  if (!dir || dir.length > 200 || dir.startsWith('/') || dir.includes('\\') || dir.includes('\0')) {
    return false;
  }
  const parts = dir.split('/');
  if (parts.some((p) => !p || p === '.' || p === '..' || !SAFE_WORKDIR_PART.test(p))) {
    return false;
  }
  return true;
}

export const iacWorkingDirSchema = z
  .string()
  .min(1)
  .max(200)
  .refine(isSafeWorkingDir, 'Working directory must be a safe relative path without traversal');

export const iacVariablesSchema = z
  .record(
    z.string().regex(/^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/),
    z.union([z.string().max(256), z.number().finite(), z.boolean()]),
  )
  .refine((vars) => Object.keys(vars).length <= 32, 'At most 32 variables are allowed')
  .refine(
    (vars) => !Object.keys(vars).some((key) => SENSITIVE_VAR_KEY.test(key)),
    'Secret-like variable names are not permitted in plan requests; use OpenBao references',
  )
  .default({});

export type IacVariables = z.infer<typeof iacVariablesSchema>;

export const iacStackCreateSchema = z
  .object({
    accountId: z.string().regex(SAFE_ID),
    name: z.string().trim().min(2).max(80).regex(/^[a-zA-Z0-9][a-zA-Z0-9 _-]*$/),
    description: z.string().trim().max(500).optional(),
    engine: z.enum(IAC_ENGINES),
    engineVersion: z.string().regex(SAFE_SEMVER, 'Engine version must be strict semver (e.g. 1.9.8)'),
    workingDir: iacWorkingDirSchema,
    environment: z.enum(IAC_ENVIRONMENTS).default('development'),
    stateBackend: z.enum(IAC_STATE_BACKENDS).default('pg_encrypted'),
    // Phase 7.1 forbids auto-apply and destructive execution at contract level.
    autoApply: z.literal(false).default(false),
    allowDestroy: z.literal(false).default(false),
  })
  .strict();

export type IacStackCreateInput = z.infer<typeof iacStackCreateSchema>;

export const iacPlanRequestSchema = z
  .object({
    trigger: z.enum(['manual', 'drift_check']).default('manual'),
    mode: z.literal('plan').default('plan'),
    variables: iacVariablesSchema,
    /** An uploaded source version. The newest one is used if this is left out. */
    sourceId: z.string().regex(SAFE_ID).optional(),
  })
  .strict();

export type IacPlanRequestInput = z.infer<typeof iacPlanRequestSchema>;

// Strict ID-only queue payload: never carry credentials, HCL source, or raw state.
export const iacPlanJobSchema = z
  .object({
    runId: z.string().regex(SAFE_ID),
    workspaceId: z.string().regex(SAFE_ID),
    accountId: z.string().regex(SAFE_ID),
    stackId: z.string().regex(SAFE_ID),
    credentialVersion: z.number().int().positive(),
    engine: z.enum(IAC_ENGINES),
    mode: z.literal('plan'),
    correlationId: z.string().min(1).max(128),
  })
  .strict();

export type IacPlanJobPayload = z.infer<typeof iacPlanJobSchema>;

export const iacInspectionFindingSchema = z
  .object({
    rule: z.enum(['public_exposure', 'encryption', 'restricted_setting', 'configuration']),
    /** `unknown`: the plan does not show enough to decide. Policy treats it like a failure. */
    outcome: z.enum(['fail', 'unknown']),
    /** Attribute name only, never its value. */
    attribute: z.string().min(1).max(100),
  })
  .strict();

export type IacInspectionFinding = z.infer<typeof iacInspectionFindingSchema>;

// Allowlisted change summary: omits raw before/after attribute maps to prevent secret exposure.
export const iacResourceChangeSchema = z
  .object({
    address: z.string().min(1).max(200),
    type: z.string().min(1).max(100),
    provider: z.string().min(1).max(64),
    action: z.enum(IAC_CHANGE_ACTIONS),
    reason: z.string().max(160).optional(),
    /** Result of inspecting the planned configuration. Absent means that it was not inspected. */
    findings: z.array(iacInspectionFindingSchema).max(20).optional(),
  })
  .strict();

export type IacResourceChange = z.infer<typeof iacResourceChangeSchema>;

export const iacPlanSummarySchema = z
  .object({
    add: z.number().int().min(0),
    change: z.number().int().min(0),
    destroy: z.number().int().min(0),
    noOp: z.number().int().min(0),
    hasChanges: z.boolean(),
    hasDestructiveChanges: z.boolean(),
    resourceChanges: z.array(iacResourceChangeSchema).max(IAC_MAX_RESOURCE_CHANGES),
    digest: z.string().regex(/^[a-f0-9]{64}$/),
  })
  .strict();

export type IacPlanSummary = z.infer<typeof iacPlanSummarySchema>;

export const iacLogEntrySchema = z
  .object({
    seq: z.number().int().positive(),
    level: z.enum(IAC_LOG_LEVELS),
    stage: z.enum(IAC_LOG_STAGES),
    message: z.string().max(IAC_MAX_LOG_MESSAGE),
    timestamp: z.string().datetime(),
  })
  .strict();

export type IacLogEntry = z.infer<typeof iacLogEntrySchema>;

export const iacApprovalDecisionSchema = z
  .object({
    decision: z.enum(['approved', 'rejected']),
    planDigest: z.string().regex(/^[a-f0-9]{64}$/),
    reason: z.string().trim().min(3).max(500),
    expiresInHours: z.number().int().min(1).max(168).default(24),
  })
  .strict();

export type IacApprovalDecisionInput = z.infer<typeof iacApprovalDecisionSchema>;

export const iacApprovalPolicySchema = z
  .object({
    requiredForEnvironments: z.array(z.enum(IAC_ENVIRONMENTS)).default(['staging', 'production']),
    requireIndependentApprover: z.boolean().default(true),
    requireFreshLoginMinutes: z.number().int().min(5).max(120).default(15),
    allowAutoApply: z.literal(false).default(false),
    allowDestroy: z.literal(false).default(false),
  })
  .strict();

export type IacApprovalPolicy = z.infer<typeof iacApprovalPolicySchema>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Which read-only cloud identity plans may assume. Names only: no secret is ever part of this. */
export const iacPlanIdentitySchema = z
  .discriminatedUnion('providerId', [
    z
      .object({
        providerId: z.literal('aws'),
        accountId: z.string().regex(/^\d{12}$/, 'AWS account ID must be 12 digits'),
        roleArn: z.string().max(512).regex(/^arn:aws:iam::\d{12}:role\/[A-Za-z0-9+=,.@/_-]+$/, 'Invalid IAM role ARN'),
        region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-\d$/, 'Invalid AWS region'),
      })
      .strict(),
    z
      .object({
        providerId: z.literal('gcp'),
        projectId: z.string().regex(/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/, 'Invalid project ID'),
        workloadIdentityProvider: z
          .string()
          .regex(
            /^projects\/\d+\/locations\/global\/workloadIdentityPools\/[a-z0-9-]+\/providers\/[a-z0-9-]+$/,
            'Invalid workload identity provider name',
          ),
        serviceAccountEmail: z
          .string()
          .regex(/^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$/, 'Invalid service account email'),
      })
      .strict(),
    z
      .object({
        providerId: z.literal('azure'),
        tenantId: z.string().regex(UUID, 'Tenant ID must be a UUID'),
        subscriptionId: z.string().regex(UUID, 'Subscription ID must be a UUID'),
        clientId: z.string().regex(UUID, 'Client ID must be a UUID'),
      })
      .strict(),
  ])
  .refine((i) => i.providerId !== 'aws' || i.roleArn.startsWith(`arn:aws:iam::${i.accountId}:role/`), {
    message: 'The IAM role must belong to the AWS account',
  });

export type IacPlanIdentity = z.infer<typeof iacPlanIdentitySchema>;

export const iacPurgeRequestSchema = z
  .object({
    /** Must repeat `<account name>/<stack name>` exactly. */
    confirmation: z.string().min(1).max(300),
    reason: z.string().trim().min(10).max(500),
  })
  .strict();

export const iacPurgeDecisionSchema = z
  .object({ decision: z.enum(['approved', 'cancelled']), reason: z.string().trim().min(3).max(500) })
  .strict();

export const iacRetentionPolicySchema = z
  .object({
    /** Days that state is kept after its account was disconnected. */
    minRetentionDays: z.number().int().min(0).max(3650),
    /** How long backups and replicas may still contain deleted state. */
    backupRetentionDays: z.number().int().min(1).max(3650),
    legalHold: z.boolean(),
    legalHoldReason: z.string().trim().min(3).max(500).nullable().default(null),
    /** User IDs of admins that an owner allows to request or authorize purges. */
    purgeAdmins: z.array(z.string().regex(SAFE_ID)).max(20).default([]),
  })
  .strict()
  .refine((p) => !p.legalHold || p.legalHoldReason, 'A legal hold needs a reason');

export type IacRetentionPolicy = z.infer<typeof iacRetentionPolicySchema>;

export const DEFAULT_IAC_RETENTION_POLICY: IacRetentionPolicy = {
  minRetentionDays: 30,
  backupRetentionDays: 35,
  legalHold: false,
  legalHoldReason: null,
  purgeAdmins: [],
};

export type IacRetirementStatus = 'pending' | 'approved' | 'purged' | 'cancelled';

export const iacPlanFilterSchema = z
  .object({
    stackId: z.string().regex(SAFE_ID).optional(),
    state: z.enum(IAC_PLAN_STATES).optional(),
    page: z.coerce.number().int().min(1).default(1),
    size: z.coerce.number().int().min(1).max(100).default(20),
  })
  .strict();

export interface ParsedIacStateRef {
  scheme: 'iacstate';
  backend: IacStateBackend;
  workspaceId: string;
  accountId: string;
  stackId: string;
  stateKey: string;
}

export function buildIacStateRef(options: {
  backend: IacStateBackend;
  workspaceId: string;
  accountId: string;
  stackId: string;
}): string {
  if (
    !SAFE_ID.test(options.workspaceId) ||
    !SAFE_ID.test(options.accountId) ||
    !SAFE_ID.test(options.stackId)
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      statusCode: 400,
      message: 'Invalid identifier for IaC state reference',
    });
  }
  return `iacstate://${options.backend}/workspaces/${options.workspaceId}/accounts/${options.accountId}/stacks/${options.stackId}`;
}

export function parseIacStateRef(stateRef: string): ParsedIacStateRef {
  let parsed: URL;
  try {
    parsed = new URL(stateRef);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      statusCode: 400,
      message: 'Malformed IaC state reference URI',
    });
  }
  if (parsed.protocol !== 'iacstate:') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      statusCode: 400,
      message: 'Unsupported IaC state reference scheme',
    });
  }
  const backend = parsed.hostname as IacStateBackend;
  const parts = parsed.pathname.replace(/^\/+/, '').split('/');
  if (
    !(IAC_STATE_BACKENDS as readonly string[]).includes(backend) ||
    parts.length !== 6 ||
    parts[0] !== 'workspaces' ||
    parts[2] !== 'accounts' ||
    parts[4] !== 'stacks' ||
    !parts[1] ||
    !parts[3] ||
    !parts[5] ||
    !SAFE_ID.test(parts[1]) ||
    !SAFE_ID.test(parts[3]) ||
    !SAFE_ID.test(parts[5])
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      statusCode: 400,
      message: 'Invalid IaC state reference path structure',
    });
  }
  return {
    scheme: 'iacstate',
    backend,
    workspaceId: parts[1],
    accountId: parts[3],
    stackId: parts[5],
    stateKey: `workspaces/${parts[1]}/accounts/${parts[3]}/stacks/${parts[5]}`,
  };
}

export function assertIacStateRef(stack: {
  workspaceId: string;
  accountId: string;
  id: string;
  stateRef: string;
}): void {
  const ref = parseIacStateRef(stack.stateRef);
  const expected = buildIacStateRef({
    backend: ref.backend,
    workspaceId: stack.workspaceId,
    accountId: stack.accountId,
    stackId: stack.id,
  });
  if (stack.stateRef !== expected) {
    throw new AppError({
      code: 'FORBIDDEN',
      statusCode: 403,
      message: 'IaC state reference does not belong to this workspace, account, and stack',
    });
  }
}

const IAC_EXTRA_PATTERNS: Array<[RegExp, string]> = [
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]'],
  [/\b(?:TF_TOKEN_[A-Za-z0-9_]+|AWS_SECRET_ACCESS_KEY|CLOUDFLARE_API_TOKEN)\s*=\s*([^\s'"]+)/gi, '[REDACTED_ENV]'],
];

export function redactIacMessage(input: string, extraSecrets: readonly string[] = []): string {
  let out = redactString(input, extraSecrets);
  for (const [pattern, replacement] of IAC_EXTRA_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out.length > IAC_MAX_LOG_MESSAGE ? out.slice(0, IAC_MAX_LOG_MESSAGE - 3) + '...' : out;
}
