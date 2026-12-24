import { AppError } from '@cloudpilot/shared';

const SAFE_SEGMENT = /^[a-zA-Z0-9_-]{1,128}$/;

export interface ParsedSecretRef {
  scheme: 'openbao';
  mount: string;
  keyPath: string;
  workspaceId: string;
  accountId: string;
}

export function buildSecretRef(options: {
  mount?: string;
  workspaceId: string;
  accountId: string;
}): string {
  const mount = options.mount ?? 'secret';
  if (!SAFE_SEGMENT.test(mount)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      statusCode: 400,
      message: 'Invalid secret store mount name',
    });
  }
  if (!SAFE_SEGMENT.test(options.workspaceId) || !SAFE_SEGMENT.test(options.accountId)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      statusCode: 400,
      message: 'Invalid workspace or account identifier for secret reference',
    });
  }
  return `openbao://${mount}/workspaces/${options.workspaceId}/accounts/${options.accountId}`;
}

export function parseSecretRef(secretRef: string): ParsedSecretRef {
  let parsed: URL;
  try {
    parsed = new URL(secretRef);
  } catch {
    throw new AppError({
      code: 'SECRET_STORE_ERROR',
      statusCode: 500,
      message: 'Malformed secret reference URI',
    });
  }

  if (parsed.protocol !== 'openbao:') {
    throw new AppError({
      code: 'SECRET_STORE_ERROR',
      statusCode: 500,
      message: 'Unsupported secret reference scheme',
    });
  }

  const mount = parsed.hostname;
  const parts = parsed.pathname.replace(/^\/+/, '').split('/');
  if (
    !SAFE_SEGMENT.test(mount) ||
    parts.length !== 4 ||
    (parts[0] !== 'workspaces' && parts[0] !== 'management' && parts[0] !== 'iac-plan') ||
    parts[2] !== 'accounts' ||
    !parts[1] ||
    !parts[3] ||
    !SAFE_SEGMENT.test(parts[1]) ||
    !SAFE_SEGMENT.test(parts[3])
  ) {
    throw new AppError({
      code: 'SECRET_STORE_ERROR',
      statusCode: 500,
      message: 'Invalid secret reference path structure',
    });
  }

  return {
    scheme: 'openbao',
    mount,
    workspaceId: parts[1],
    accountId: parts[3],
    keyPath: `${parts[0]}/${parts[1]}/accounts/${parts[3]}`,
  };
}

export function assertAccountSecretRef(account: {
  id: string;
  workspaceId: string;
  secretRef: string;
}): void {
  const ref = parseSecretRef(account.secretRef);
  const expected = buildSecretRef({
    mount: ref.mount,
    workspaceId: account.workspaceId,
    accountId: account.id,
  });
  if (account.secretRef !== expected) {
    throw new AppError({
      code: 'SECRET_PERMISSION_DENIED',
      statusCode: 403,
      message: 'Credential reference does not belong to this workspace account',
    });
  }
}

export function managementRef(workspaceId: string, accountId: string): string {
  return buildSecretRef({ workspaceId, accountId }).replace('/workspaces/', '/management/');
}

export function iacPlanRef(workspaceId: string, accountId: string, mount = 'secret'): string {
  return buildSecretRef({ mount, workspaceId, accountId }).replace('/workspaces/', '/iac-plan/');
}

export function assertIacPlanSecretRef(account: {
  id: string;
  workspaceId: string;
  secretRef: string;
}): void {
  const ref = parseSecretRef(account.secretRef);
  const expected = iacPlanRef(account.workspaceId, account.id, ref.mount);
  if (account.secretRef !== expected) {
    throw new AppError({
      code: 'SECRET_PERMISSION_DENIED',
      statusCode: 403,
      message: 'IaC plan credential reference does not belong to this workspace account',
    });
  }
}
